//! Which names a vault may have. The one rule for the vault list, new vaults and restored ones.

/// The single charset/shape gate for vault names (used by BOTH `resolve_vault` and
/// `list_vaults`): letters, numbers, spaces, `- _ .`, max 64 chars, no leading dot, no
/// separators, no dot-only names. Also keeps HTML/JS metacharacters (`<>"'` `` ` ``) out of
/// any name the UI renders.
pub fn is_safe_vault_name(name: &str) -> bool {
    let charset_ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '));
    // Belt-and-braces: forbid path separators, dot-only names (`.`, `..`), and any name
    // containing a path component boundary. The resolved file must live directly in the
    // vault dir.
    let traversal = name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.starts_with('.');
    charset_ok && !traversal
}
