//! Well-known field (column) names, copied verbatim from the legacy `BaseImporter`
//! (`passwordFieldNames`, `usernameFieldNames`, `notesFieldNames`, `uriFieldNames`), including the
//! non-English entries. Entries are lowercase.

/// Field names that hold a password or other secret.
pub(crate) const PASSWORD_FIELD_NAMES: &[&str] = &[
    "password",
    "pass word",
    "passphrase",
    "pass phrase",
    "pass",
    "code",
    "code word",
    "codeword",
    "secret",
    "secret word",
    "personpwd",
    "key",
    "keyword",
    "key word",
    "keyphrase",
    "key phrase",
    "form_pw",
    "wppassword",
    "pin",
    "pwd",
    "pw",
    "pword",
    "passwd",
    "p",
    "serial",
    "serial#",
    "license key",
    "reg #",
    // Non-English names
    "passwort",
];

/// Field names that hold a username or login identifier.
pub(crate) const USERNAME_FIELD_NAMES: &[&str] = &[
    "user",
    "name",
    "user name",
    "username",
    "login name",
    "email",
    "e-mail",
    "id",
    "userid",
    "user id",
    "login",
    "form_loginname",
    "wpname",
    "mail",
    "loginid",
    "login id",
    "log",
    "personlogin",
    "first name",
    "last name",
    "card#",
    "account #",
    "member",
    "member #",
    // Non-English names
    "nom",
    "benutzername",
];

/// Field names that hold free-form notes.
pub(crate) const NOTES_FIELD_NAMES: &[&str] = &[
    "note",
    "notes",
    "comment",
    "comments",
    "memo",
    "description",
    "free form",
    "freeform",
    "free text",
    "freetext",
    "free",
    // Non-English names
    "kommentar",
];

/// Field names that hold a URI.
pub(crate) const URI_FIELD_NAMES: &[&str] = &[
    "url",
    "hyper link",
    "hyperlink",
    "link",
    "host",
    "hostname",
    "host name",
    "server",
    "address",
    "hyper ref",
    "href",
    "web",
    "website",
    "web site",
    "site",
    "web-site",
    "uri",
    // Non-English names
    "ort",
    "adresse",
];

/// Whether `field` is one of `names`, ignoring case.
///
/// Equivalent to the legacy `names.indexOf(field.toLowerCase()) > -1`. The field is not trimmed.
/// (A few legacy importers look up the raw, un-lowercased name; those can use
/// `names.contains(&field)` instead.)
pub(crate) fn is_field_name(names: &[&str], field: &str) -> bool {
    let lower = field.to_lowercase();
    names.contains(&lower.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_match_legacy_lengths_and_samples() {
        assert_eq!(PASSWORD_FIELD_NAMES.len(), 29);
        assert_eq!(USERNAME_FIELD_NAMES.len(), 26);
        assert_eq!(NOTES_FIELD_NAMES.len(), 12);
        assert_eq!(URI_FIELD_NAMES.len(), 19);

        assert!(PASSWORD_FIELD_NAMES.contains(&"reg #"));
        assert!(PASSWORD_FIELD_NAMES.contains(&"passwort"));
        assert!(USERNAME_FIELD_NAMES.contains(&"benutzername"));
        assert!(NOTES_FIELD_NAMES.contains(&"kommentar"));
        assert!(URI_FIELD_NAMES.contains(&"adresse"));
    }

    #[test]
    fn entries_are_lowercase_and_unique() {
        for names in [
            PASSWORD_FIELD_NAMES,
            USERNAME_FIELD_NAMES,
            NOTES_FIELD_NAMES,
            URI_FIELD_NAMES,
        ] {
            for (i, name) in names.iter().enumerate() {
                assert_eq!(*name, name.to_lowercase());
                assert!(!names[..i].contains(name), "duplicate {name}");
            }
        }
    }

    #[test]
    fn lookup_ignores_case() {
        assert!(is_field_name(PASSWORD_FIELD_NAMES, "Password"));
        assert!(is_field_name(PASSWORD_FIELD_NAMES, "PASSWORT"));
        assert!(is_field_name(USERNAME_FIELD_NAMES, "E-Mail"));
        assert!(is_field_name(NOTES_FIELD_NAMES, "Free Text"));
        assert!(is_field_name(URI_FIELD_NAMES, "WebSite"));
    }

    #[test]
    fn lookup_rejects_non_members_and_does_not_trim() {
        assert!(!is_field_name(PASSWORD_FIELD_NAMES, "username"));
        assert!(!is_field_name(PASSWORD_FIELD_NAMES, " password"));
        assert!(!is_field_name(URI_FIELD_NAMES, ""));
    }
}
