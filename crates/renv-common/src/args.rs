//! Shell-free argument string tokenizer.
//!
//! Splits a single `--args "..."` string into discrete `argv` tokens without invoking
//! any OS shell (`cmd.exe`, `/bin/sh`) and without performing variable expansion,
//! command substitution, or globbing.

use crate::{RenvError, Result};

/// Tokenizes an argument string into discrete arguments without shell interpolation.
///
/// Supported quoting rules:
/// - Whitespace separates unquoted arguments.
/// - Single quotes `'...'` preserve all characters literally until the matching `'`.
/// - Double quotes `"..."` group whitespace; `\"` and `\\` escape quote/backslash inside
///   double quotes, while other backslashes (such as Windows paths `C:\dir\file`) are kept literally.
/// - Returns `Err(RenvError::InvalidArgument)` on unterminated quotes.
pub fn split_args_no_shell(input: &str) -> Result<Vec<String>> {
    if input.contains('\0') {
        return Err(RenvError::InvalidArgument(
            "argument string contains an embedded NUL byte".to_string(),
        ));
    }
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            c if c.is_whitespace() => {
                if in_token {
                    args.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            '\'' => {
                in_token = true;
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '\'' {
                        closed = true;
                        break;
                    }
                    current.push(c);
                }
                if !closed {
                    return Err(RenvError::InvalidArgument(
                        "unterminated single quote in --args string".to_string(),
                    ));
                }
            }
            '"' => {
                in_token = true;
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c == '"' {
                        closed = true;
                        break;
                    }
                    if c == '\\' {
                        match chars.peek().copied() {
                            Some('"') | Some('\\') => {
                                current.push(chars.next().unwrap());
                            }
                            _ => current.push('\\'),
                        }
                    } else {
                        current.push(c);
                    }
                }
                if !closed {
                    return Err(RenvError::InvalidArgument(
                        "unterminated double quote in --args string".to_string(),
                    ));
                }
            }
            c => {
                in_token = true;
                current.push(c);
            }
        }
    }

    if in_token {
        args.push(current);
    }

    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_quotes_and_preserves_windows_paths_without_shell_expansion() {
        let parsed = split_args_no_shell(
            r#"--flag "hello world" 'literal $VAR $(whoami)' "C:\Program Files\App\bin" --quoted="a \"b\" c""#,
        )
        .unwrap();
        assert_eq!(
            parsed,
            vec![
                "--flag",
                "hello world",
                "literal $VAR $(whoami)",
                r"C:\Program Files\App\bin",
                r#"--quoted=a "b" c"#,
            ]
        );
    }

    #[test]
    fn preserves_empty_quoted_argument_and_rejects_unterminated() {
        assert_eq!(split_args_no_shell(r#"--empty """#).unwrap(), vec!["--empty", ""]);
        assert!(split_args_no_shell(r#""unterminated"#).is_err());
        assert!(split_args_no_shell("'unterminated").is_err());
        assert!(split_args_no_shell("bad\0arg").is_err());
    }
}
