//! [`BwStream`], a stream produced a chunk at a time that JavaScript receives as an
//! `AsyncIterable`.
//!
//! The iterable is a plain object built at runtime, so it needs no JavaScript shipped next to the
//! wasm module.

use std::{cell::RefCell, collections::VecDeque, marker::PhantomData, rc::Rc};

use futures::{Stream, StreamExt, stream::LocalBoxStream};
use wasm_bindgen::{JsValue, closure::Closure, prelude::wasm_bindgen};
use wasm_bindgen_futures::{
    JsFuture, future_to_promise,
    js_sys::{Object, Promise, Reflect, Symbol},
};

use crate::{Never, ToWasm, TsError, WireError};

#[wasm_bindgen(typescript_custom_section)]
const TS_CUSTOM_TYPES: &'static str = r#"
/**
 * One result from a stream of results. When `ok` is true, the item succeeded and `value` holds it.
 * When `ok` is false, the item failed and `error` holds what the method returns for a failure,
 * such as the cipher that could not be decrypted. Check `ok` before reading either.
 */
export type BwResult<T, E> = { ok: true; value: T } | { ok: false; error: E };
"#;

/// Chunks of items already converted to JavaScript values, or the error that ends the stream.
type Chunks = LocalBoxStream<'static, Result<Vec<JsValue>, JsValue>>;

/// A stream that JavaScript receives as an `AsyncIterable<T>`.
///
/// Return it from a `#[wasm_export]` method, which declares its TypeScript type. Build it with
/// [`BwStream::new`], or with [`BwStream::from_results`] to hand out each item as a `BwResult`.
///
/// Items are converted to JavaScript one chunk at a time, when JavaScript asks for them. An error
/// from the stream rejects the pending `next()` and ends the iteration.
pub struct BwStream<T> {
    chunks: Chunks,
    item: PhantomData<fn() -> T>,
}

impl<T: ToWasm<Wire: Into<JsValue>> + 'static> BwStream<T> {
    /// Creates a stream from chunks of items. An `Err` ends the stream.
    pub fn new<F: Into<JsValue>>(chunks: impl Stream<Item = Result<Vec<T>, F>> + 'static) -> Self {
        Self::from_converted(chunks, to_js)
    }
}

impl<T, E> BwStream<Result<T, E>>
where
    T: ToWasm<Wire: Into<JsValue>> + 'static,
    E: ToWasm<Wire: Into<JsValue>> + 'static,
{
    /// Creates a stream from chunks of results. Each item reaches JavaScript as a `BwResult`, so an
    /// `Err` item does not end the stream. An `Err` chunk does.
    pub fn from_results<F: Into<JsValue>>(
        chunks: impl Stream<Item = Result<Vec<Result<T, E>>, F>> + 'static,
    ) -> Self {
        Self::from_converted(chunks, |item| {
            Ok(match item {
                Ok(value) => object(&[("ok", &true.into()), ("value", &to_js(value)?)]),
                Err(error) => object(&[("ok", &false.into()), ("error", &to_js(error)?)]),
            })
        })
    }
}

impl<T> BwStream<T> {
    /// An item that fails to convert ends the stream with the conversion error a `#[wasm_export]`
    /// shim throws.
    fn from_converted<I: 'static, F: Into<JsValue>>(
        chunks: impl Stream<Item = Result<Vec<I>, F>> + 'static,
        convert: fn(I) -> Result<JsValue, WireError>,
    ) -> Self {
        let chunks = chunks
            .map(move |chunk| match chunk {
                Ok(items) => items
                    .into_iter()
                    .map(convert)
                    .collect::<Result<_, _>>()
                    .map_err(|err| TsError::<Never>::Conversion(err).into()),
                Err(error) => Err(error.into()),
            })
            .boxed_local();
        Self {
            chunks,
            item: PhantomData,
        }
    }
}

impl<T> From<BwStream<T>> for JsValue {
    fn from(stream: BwStream<T>) -> Self {
        async_iterator(stream.chunks)
    }
}

/// Crosses as a plain `JsValue`; `#[wasm_export]` declares the `AsyncIterable` type it carries.
impl<T> ToWasm for BwStream<T> {
    type Wire = JsValue;

    fn to_wire(self) -> Result<Self::Wire, WireError> {
        Ok(self.into())
    }
}

/// Converts `value` into the JavaScript value a `#[wasm_export]` shim would return for it.
fn to_js<T: ToWasm<Wire: Into<JsValue>>>(value: T) -> Result<JsValue, WireError> {
    Ok(value.to_wire()?.into())
}

/// What `next()` and `return()` share. Neither holds a borrow across an `.await`.
struct State {
    /// `None` once the stream ended, failed or was closed, and while a pull has it.
    chunks: Option<Chunks>,
    /// Converted items not yet handed out.
    buffer: VecDeque<JsValue>,
    /// The latest `next()` that had to wait, which the next one waits for in turn.
    tail: Option<Promise>,
    /// `next()` calls that are waiting or pulling.
    queued: u32,
    /// Set by `return()`, so a pull still in flight drops what it receives.
    closed: bool,
}

/// Builds `{ next, return, [Symbol.asyncIterator] }` over `chunks`.
///
/// Each chunk is converted when it arrives and handed out one item per `next()`, so WASM memory
/// holds at most one chunk. A `next()` with a converted item waiting resolves without polling the
/// stream, and overlapping calls run in call order. An empty chunk is skipped. After an error,
/// later calls return done. `return()`, which `break` in a `for await` calls, drops the stream and
/// the waiting items, and so does the end of the stream.
///
/// The closures go to the JavaScript garbage collector, which frees their Rust side when the
/// functions are collected. They capture only [`State`], never the iterator object: a Rust
/// reference to the object would keep it, and so the closures, alive forever.
fn async_iterator(chunks: Chunks) -> JsValue {
    let state = Rc::new(RefCell::new(State {
        chunks: Some(chunks),
        buffer: VecDeque::new(),
        tail: None,
        queued: 0,
        closed: false,
    }));
    let iterator = Object::new();

    let next = {
        let state = state.clone();
        Closure::<dyn FnMut() -> Promise>::new(move || next(&state)).into_js_value()
    };
    let close = Closure::<dyn FnMut(JsValue) -> Promise>::new(move |value| close(&state, value))
        .into_js_value();
    // `[Symbol.asyncIterator]()` returns the iterator itself. `Object.prototype.valueOf` returns
    // its `this`, which a closure cannot see without capturing the object.
    let value_of = get(&iterator, &"valueOf".into());

    set(&iterator, &"next".into(), &next);
    set(&iterator, &"return".into(), &close);
    set(&iterator, &Symbol::async_iterator(), &value_of);
    iterator.into()
}

fn next(state: &Rc<RefCell<State>>) -> Promise {
    let mut current = state.borrow_mut();
    if current.queued == 0 {
        if let Some(item) = current.buffer.pop_front() {
            return Promise::resolve(&result(&item, false));
        }
        if current.chunks.is_none() {
            return Promise::resolve(&result(&JsValue::UNDEFINED, true));
        }
    }

    let previous = current.tail.take();
    current.queued += 1;
    drop(current);

    let pulling = state.clone();
    let promise = future_to_promise(async move {
        if let Some(previous) = previous {
            // Only the order matters here; the previous call reports its own failure.
            let _ = JsFuture::from(previous).await;
        }
        let result = pull(&pulling).await;
        let mut current = pulling.borrow_mut();
        current.queued -= 1;
        if current.queued == 0 {
            current.tail = None;
        }
        result
    });
    state.borrow_mut().tail = Some(promise.clone());
    promise
}

/// Hands out the next item, polling the stream for a chunk while none is waiting.
async fn pull(state: &Rc<RefCell<State>>) -> Result<JsValue, JsValue> {
    loop {
        let mut chunks = {
            let mut current = state.borrow_mut();
            if let Some(item) = current.buffer.pop_front() {
                return Ok(result(&item, false));
            }
            match current.chunks.take() {
                Some(chunks) => chunks,
                None => return Ok(result(&JsValue::UNDEFINED, true)),
            }
        };

        let chunk = chunks.next().await;
        let mut current = state.borrow_mut();
        if current.closed {
            return Ok(result(&JsValue::UNDEFINED, true));
        }
        match chunk {
            Some(Ok(items)) => {
                current.buffer.extend(items);
                current.chunks = Some(chunks);
            }
            Some(Err(error)) => return Err(error),
            None => return Ok(result(&JsValue::UNDEFINED, true)),
        }
    }
}

fn close(state: &Rc<RefCell<State>>, value: JsValue) -> Promise {
    let mut current = state.borrow_mut();
    current.closed = true;
    current.chunks = None;
    current.buffer.clear();
    Promise::resolve(&result(&value, true))
}

/// An iterator result, `{ value, done }`.
fn result(value: &JsValue, done: bool) -> JsValue {
    object(&[("value", value), ("done", &done.into())])
}

/// A plain object with `fields`.
fn object(fields: &[(&str, &JsValue)]) -> JsValue {
    let object = Object::new();
    for (key, value) in fields {
        set(&object, &(*key).into(), value);
    }
    object.into()
}

fn get(object: &Object, key: &JsValue) -> JsValue {
    Reflect::get(object, key).expect("a plain object has no throwing getters")
}

fn set(object: &Object, key: &JsValue, value: &JsValue) {
    Reflect::set(object, key, value).expect("a plain object has no throwing setters");
}
