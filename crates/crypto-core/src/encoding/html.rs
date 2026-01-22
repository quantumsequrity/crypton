//! HTML entity encoding and decoding

use crate::{CryptoError, CryptoResult};
use std::collections::HashMap;

/// HTML encode special characters to entities
pub fn html_encode(input: &str) -> String {
    let mut result = String::with_capacity(input.len() * 2);

    for c in input.chars() {
        match c {
            '&' => result.push_str("&amp;"),
            '<' => result.push_str("&lt;"),
            '>' => result.push_str("&gt;"),
            '"' => result.push_str("&quot;"),
            '\'' => result.push_str("&#39;"),
            _ => result.push(c),
        }
    }

    result
}

/// HTML encode all non-ASCII characters as numeric entities
pub fn html_encode_all(input: &str) -> String {
    let mut result = String::with_capacity(input.len() * 6);

    for c in input.chars() {
        match c {
            '&' => result.push_str("&amp;"),
            '<' => result.push_str("&lt;"),
            '>' => result.push_str("&gt;"),
            '"' => result.push_str("&quot;"),
            '\'' => result.push_str("&#39;"),
            c if c.is_ascii() && c >= ' ' => result.push(c),
            c => result.push_str(&format!("&#x{:X};", c as u32)),
        }
    }

    result
}

/// HTML decode entities to characters
pub fn html_decode(input: &str) -> String {
    let named_entities: HashMap<&str, char> = [
        ("amp", '&'),
        ("lt", '<'),
        ("gt", '>'),
        ("quot", '"'),
        ("apos", '\''),
        ("nbsp", '\u{00A0}'),
        ("copy", '\u{00A9}'),
        ("reg", '\u{00AE}'),
        ("trade", '\u{2122}'),
        ("euro", '\u{20AC}'),
        ("pound", '\u{00A3}'),
        ("yen", '\u{00A5}'),
        ("cent", '\u{00A2}'),
        ("deg", '\u{00B0}'),
        ("plusmn", '\u{00B1}'),
        ("para", '\u{00B6}'),
        ("sect", '\u{00A7}'),
        ("middot", '\u{00B7}'),
        ("bull", '\u{2022}'),
        ("hellip", '\u{2026}'),
        ("mdash", '\u{2014}'),
        ("ndash", '\u{2013}'),
        ("lsquo", '\u{2018}'),
        ("rsquo", '\u{2019}'),
        ("ldquo", '\u{201C}'),
        ("rdquo", '\u{201D}'),
        ("laquo", '\u{00AB}'),
        ("raquo", '\u{00BB}'),
    ]
    .iter()
    .cloned()
    .collect();

    let mut result = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '&' {
            let mut entity = String::new();
            let mut found_semicolon = false;

            while let Some(&next) = chars.peek() {
                if next == ';' {
                    chars.next();
                    found_semicolon = true;
                    break;
                }
                if !next.is_alphanumeric() && next != '#' {
                    break;
                }
                entity.push(chars.next().unwrap());
                if entity.len() > 10 {
                    break;
                }
            }

            if found_semicolon && !entity.is_empty() {
                if entity.starts_with('#') {
                    // Numeric entity
                    let num_str = &entity[1..];
                    let code_point = if num_str.starts_with('x') || num_str.starts_with('X') {
                        u32::from_str_radix(&num_str[1..], 16).ok()
                    } else {
                        num_str.parse::<u32>().ok()
                    };

                    if let Some(cp) = code_point {
                        if let Some(decoded_char) = char::from_u32(cp) {
                            result.push(decoded_char);
                            continue;
                        }
                    }
                } else if let Some(&decoded_char) = named_entities.get(entity.as_str()) {
                    result.push(decoded_char);
                    continue;
                }
            }

            // If we couldn't decode, put back the original
            result.push('&');
            result.push_str(&entity);
            if found_semicolon {
                result.push(';');
            }
        } else {
            result.push(c);
        }
    }

    result
}

/// Convert string to HTML numeric entities (decimal)
pub fn to_html_decimal_entities(input: &str) -> String {
    input
        .chars()
        .map(|c| format!("&#{};", c as u32))
        .collect()
}

/// Convert string to HTML numeric entities (hexadecimal)
pub fn to_html_hex_entities(input: &str) -> String {
    input
        .chars()
        .map(|c| format!("&#x{:X};", c as u32))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_html_encode_decode() {
        let original = "<script>alert('XSS')</script>";
        let encoded = html_encode(original);
        assert_eq!(encoded, "&lt;script&gt;alert(&#39;XSS&#39;)&lt;/script&gt;");

        let decoded = html_decode(&encoded);
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_html_numeric_entities() {
        let encoded = "&#72;&#101;&#108;&#108;&#111;";
        let decoded = html_decode(encoded);
        assert_eq!(decoded, "Hello");
    }

    #[test]
    fn test_html_hex_entities() {
        let encoded = "&#x48;&#x65;&#x6C;&#x6C;&#x6F;";
        let decoded = html_decode(encoded);
        assert_eq!(decoded, "Hello");
    }

    #[test]
    fn test_to_html_entities() {
        let input = "Hi";
        let decimal = to_html_decimal_entities(input);
        assert_eq!(decimal, "&#72;&#105;");

        let hex = to_html_hex_entities(input);
        assert_eq!(hex, "&#x48;&#x69;");
    }
}
