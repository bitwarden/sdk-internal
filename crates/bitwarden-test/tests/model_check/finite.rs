//! The `Finite` derive lists every value of a finite type.

use bitwarden_test::model_check::Finite;

#[derive(Clone, Debug, PartialEq, Finite)]
enum Peer {
    A,
    B,
}

#[derive(Clone, Debug, PartialEq, Finite)]
enum Frame {
    Start,
    Finish,
    Message(bool),
}

#[derive(Clone, Debug, PartialEq, Finite)]
enum Choice {
    Send { from: Peer, frame: Frame },
    TimerFires(Peer),
    Restart,
}

#[derive(Clone, Debug, PartialEq, Finite)]
struct Fault {
    peer: Peer,
    write_fails: bool,
}

#[derive(Clone, Debug, PartialEq, Finite)]
struct Wrapper<Inner>(Option<Inner>);

#[test]
fn unit_variants_come_in_declaration_order() {
    assert_eq!(Peer::all(), [Peer::A, Peer::B]);
}

#[test]
fn variants_with_fields_list_every_combination_first_field_slowest() {
    assert_eq!(
        Frame::all(),
        [
            Frame::Start,
            Frame::Finish,
            Frame::Message(false),
            Frame::Message(true)
        ]
    );
    let choices = Choice::all();
    assert_eq!(choices.len(), 2 * 4 + 2 + 1);
    assert_eq!(
        choices[..5],
        [
            Choice::Send {
                from: Peer::A,
                frame: Frame::Start
            },
            Choice::Send {
                from: Peer::A,
                frame: Frame::Finish
            },
            Choice::Send {
                from: Peer::A,
                frame: Frame::Message(false)
            },
            Choice::Send {
                from: Peer::A,
                frame: Frame::Message(true)
            },
            Choice::Send {
                from: Peer::B,
                frame: Frame::Start
            },
        ]
    );
    assert_eq!(choices[10], Choice::Restart);
}

#[test]
fn structs_and_generic_types_derive_too() {
    assert_eq!(
        Fault::all(),
        [
            Fault {
                peer: Peer::A,
                write_fails: false
            },
            Fault {
                peer: Peer::A,
                write_fails: true
            },
            Fault {
                peer: Peer::B,
                write_fails: false
            },
            Fault {
                peer: Peer::B,
                write_fails: true
            },
        ]
    );
    assert_eq!(
        Wrapper::<Peer>::all(),
        [
            Wrapper(None),
            Wrapper(Some(Peer::A)),
            Wrapper(Some(Peer::B))
        ]
    );
}

#[test]
fn tuples_list_every_combination() {
    assert_eq!(
        <(Peer, bool)>::all(),
        [
            (Peer::A, false),
            (Peer::A, true),
            (Peer::B, false),
            (Peer::B, true)
        ]
    );
    assert_eq!(<(bool, bool, bool)>::all().len(), 8);
}
