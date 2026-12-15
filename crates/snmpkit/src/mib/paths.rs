//! Helpers for turning user-supplied text into MIB file and directory paths.

use std::path::PathBuf;

/// Split a `MIBDIRS`-style list into directories.
///
/// `;` always separates entries. `:` also separates entries except on Windows, where it is
/// part of drive letters such as `C:\mibs`. A leading `+` (net-snmp's "add to the default
/// list" marker) is removed, and each entry is cleaned with [`clean_path_input`].
pub fn split_mib_dirs(list: &str) -> Vec<PathBuf> {
    split_with(list, !cfg!(windows))
}

fn split_with(list: &str, colon_separates: bool) -> Vec<PathBuf> {
    list.split(|c| c == ';' || (colon_separates && c == ':'))
        .map(|s| s.trim().trim_start_matches('+'))
        .map(clean_path_input)
        .filter(|p| !p.as_os_str().is_empty())
        .collect()
}

/// Clean a path typed or pasted by a user: trims whitespace and removes one pair of
/// surrounding quotes, as added by Windows Explorer's "Copy as path".
pub fn clean_path_input(text: &str) -> PathBuf {
    let t = text.trim();
    let t = ['"', '\''].iter().find_map(|q| t.strip_prefix(*q).and_then(|s| s.strip_suffix(*q))).unwrap_or(t);
    PathBuf::from(t.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strs(v: Vec<PathBuf>) -> Vec<String> {
        v.into_iter().map(|p| p.to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn windows_style_list_keeps_drive_letters() {
        assert_eq!(
            strs(split_with(r"C:\mibs;D:\Program Files\Net-SNMP\mibs;;", false)),
            [r"C:\mibs", r"D:\Program Files\Net-SNMP\mibs"]
        );
    }

    #[test]
    fn unix_style_list_splits_on_colon_and_semicolon() {
        assert_eq!(
            strs(split_with("/usr/share/snmp/mibs:+/opt/mibs;/x", true)),
            ["/usr/share/snmp/mibs", "/opt/mibs", "/x"]
        );
    }

    #[test]
    fn quotes_are_removed() {
        assert_eq!(clean_path_input(r#"  "C:\Users\me\My MIBs"  "#), PathBuf::from(r"C:\Users\me\My MIBs"));
        assert_eq!(clean_path_input("'/tmp/a b'"), PathBuf::from("/tmp/a b"));
        assert_eq!(clean_path_input(r"\\server\share\mibs"), PathBuf::from(r"\\server\share\mibs"));
        assert_eq!(clean_path_input(r#""unbalanced"#), PathBuf::from(r#""unbalanced"#));
    }
}
