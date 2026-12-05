//! Schema rule: required fields are present, every field is within its bounds.

use super::Violation;
use crate::entry::Entry;
use crate::policy::{FieldKind, FieldRule, SchemaRule};

/// Checks `entry` against `rule` in one merge pass over the two sorted tag lists.
pub fn check(rule: &SchemaRule, entry: &Entry<'_>) -> Result<(), Violation> {
    if entry.bytes().len() > rule.max_entry_bytes as usize {
        return Err(Violation::EntryTooLarge);
    }
    let fields = entry.fields();
    let mut field_index = 0usize;
    for field_rule in &rule.fields {
        // Fields with smaller tags than this rule have no rule of their own.
        while field_index < fields.len() && fields[field_index].tag < field_rule.tag {
            if !rule.allow_unknown {
                return Err(Violation::FieldUnknown {
                    tag: fields[field_index].tag,
                });
            }
            field_index += 1;
        }
        if field_index < fields.len() && fields[field_index].tag == field_rule.tag {
            check_field(field_rule, fields[field_index].value)?;
            field_index += 1;
        } else if field_rule.required {
            return Err(Violation::FieldMissing {
                tag: field_rule.tag,
            });
        }
    }
    if field_index < fields.len() && !rule.allow_unknown {
        return Err(Violation::FieldUnknown {
            tag: fields[field_index].tag,
        });
    }
    assert!(field_index <= fields.len());
    Ok(())
}

fn check_field(rule: &FieldRule, value: &[u8]) -> Result<(), Violation> {
    assert!(rule.min_len <= rule.max_len);
    let len = value.len();
    if len < usize::from(rule.min_len) || len > usize::from(rule.max_len) {
        return Err(Violation::FieldLength { tag: rule.tag });
    }
    let kind_ok = match rule.kind {
        FieldKind::Bytes => true,
        FieldKind::Ascii => value.iter().all(|byte| (0x20..=0x7e).contains(byte)),
    };
    if !kind_ok {
        return Err(Violation::FieldKind { tag: rule.tag });
    }
    Ok(())
}
