// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Descriptor-guided protobuf wire validation (RFC 0027).
//!
//! `prost` silently discards unknown field tags and decodes unknown enum
//! integers as raw `i32` values. Under version skew that drops restrictions a
//! newer client or gateway wrote. This module walks raw protobuf bytes against
//! the compiled descriptors *before* `prost` decodes them and reports every
//! unknown tag, reserved tag, or unrecognized enum value.
//!
//! The walk allocates nothing per field: `string` and `bytes` payloads are
//! skipped by length, and only embedded messages are descended into.
//! `google.protobuf.Struct`, `Value`, and `ListValue` need no special case:
//! their caller-authored keys are map keys, so only the wrapper tags are
//! checked.

pub mod ingress;
pub mod sandbox_policy;
pub mod stored;

use std::collections::HashMap;
use std::fmt;
use std::sync::LazyLock;

use openshell_core::rpc_error::{self, ErrorDetails, StatusExt};
use prost_reflect::{
    DescriptorPool, ExtensionDescriptor, FieldDescriptor, Kind, MessageDescriptor,
};
use tonic::{Code, Status};

/// Maximum embedded-message nesting below the root message.
pub const MAX_DEPTH: usize = 32;

/// Violations collected before the scan stops.
pub const MAX_VIOLATIONS: usize = 16;

/// Reserved tags that stored policies written before 0.1.0 may still carry.
///
/// `NetworkBinary` tag 2 held the `advisor_proposed` boolean, so only a varint
/// is the legacy field; `decode_stored_policy` migrates it. Pass this to
/// [`ScanOptions::allowed_reserved`] only on stored policy loaders, never at
/// ingress.
pub const LEGACY_STORED_POLICY_RESERVED: &[ReservedException<'static>] = &[ReservedException {
    message: "openshell.sandbox.v1.NetworkBinary",
    tag: 2,
    wire_type: WIRE_VARINT,
}];

/// A reserved field a scan tolerates: the exact message, tag, and wire type
/// of a legacy encoding.
#[derive(Debug, Clone, Copy)]
pub struct ReservedException<'a> {
    pub message: &'a str,
    pub tag: u32,
    pub wire_type: u8,
}

const SECRET_EXTENSION: &str = "openshell.options.v1.secret";
const MAX_FIELD_NUMBER: u64 = (1 << 29) - 1;

static DESCRIPTORS: LazyLock<DescriptorPool> = LazyLock::new(|| {
    let mut pool = DescriptorPool::decode(openshell_core::FILE_DESCRIPTOR_SET)
        .expect("the embedded public protobuf descriptor set must be valid");
    pool.decode_file_descriptor_set(crate::storage_proto::STORAGE_FILE_DESCRIPTOR_SET)
        .expect("the embedded storage protobuf descriptor set must be valid");
    pool
});

static SECRET: LazyLock<Option<ExtensionDescriptor>> =
    LazyLock::new(|| DESCRIPTORS.get_extension_by_name(SECRET_EXTENSION));

/// Look up a public or storage message descriptor by full name.
pub fn message_descriptor(full_name: &str) -> Option<MessageDescriptor> {
    DESCRIPTORS.get_message_by_name(full_name)
}

/// What the scanner found wrong with one field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViolationKind {
    /// A field number the message does not declare.
    UnknownField { tag: u32 },
    /// A field number the message reserves.
    ReservedField { tag: u32 },
    /// An enum integer the enum does not declare. `value` is `None` on
    /// fields marked `(openshell.options.v1.secret)`.
    UnknownEnumValue { value: Option<i32> },
}

/// One rejected field, addressed by its dotted path from the root message.
///
/// Repeated message fields carry their wire occurrence index (`rules[2]`) and
/// map values carry `[*]`, so the path never echoes a caller-authored key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldViolation {
    pub path: String,
    pub kind: ViolationKind,
}

impl FieldViolation {
    /// `google.rpc.BadRequest.FieldViolation.field`: `<path>#<tag>` for
    /// unknown or reserved tags and `<path>` for enum values.
    pub fn field(&self) -> String {
        match self.kind {
            ViolationKind::UnknownField { tag } | ViolationKind::ReservedField { tag } => {
                format!("{}#{tag}", self.path)
            }
            ViolationKind::UnknownEnumValue { .. } => self.path.clone(),
        }
    }

    /// Human-readable description that never echoes field contents.
    pub fn description(&self) -> String {
        match self.kind {
            ViolationKind::UnknownField { tag } => format!("unknown field {tag}"),
            ViolationKind::ReservedField { tag } => format!("reserved field {tag}"),
            ViolationKind::UnknownEnumValue { value: Some(value) } => {
                format!("unrecognized enum value {value}")
            }
            ViolationKind::UnknownEnumValue { value: None } => "unrecognized enum value".into(),
        }
    }
}

/// Why a protobuf payload failed wire validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireRejection {
    /// The bytes are not a well-formed encoding of the message.
    Malformed(&'static str),
    /// Embedded messages nest deeper than [`MAX_DEPTH`].
    TooDeep,
    /// Fields or enum values this build does not know.
    Violations {
        violations: Vec<FieldViolation>,
        /// More violations followed the first [`MAX_VIOLATIONS`].
        truncated: bool,
    },
}

impl WireRejection {
    /// Ingress status for a rejected request frame.
    ///
    /// Unknown fields map to `INVALID_ARGUMENT` with `ErrorInfo` reason
    /// `UNKNOWN_PROTOBUF_FIELD` and one `BadRequest` violation per field.
    pub fn into_status(self) -> Status {
        match self {
            Self::Malformed(_) | Self::TooDeep => Status::invalid_argument(self.to_string()),
            Self::Violations { violations, .. } => {
                let mut details = ErrorDetails::with_error_info(
                    rpc_error::UNKNOWN_PROTOBUF_FIELD,
                    rpc_error::ERROR_DOMAIN,
                    HashMap::from([(
                        "gateway_version".to_string(),
                        openshell_core::VERSION.to_string(),
                    )]),
                );
                for violation in &violations {
                    details.add_bad_request_violation(violation.field(), violation.description());
                }
                Status::with_error_details(
                    Code::InvalidArgument,
                    format!(
                        "request uses protobuf fields or enum values unknown to gateway {}; \
                         upgrade the gateway or omit the newer fields",
                        openshell_core::VERSION
                    ),
                    details,
                )
            }
        }
    }
}

impl fmt::Display for WireRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(reason) => write!(f, "malformed protobuf message: {reason}"),
            Self::TooDeep => write!(f, "protobuf message nesting exceeds {MAX_DEPTH} levels"),
            Self::Violations {
                violations,
                truncated,
            } => {
                f.write_str("unknown protobuf fields or enum values:")?;
                for (index, violation) in violations.iter().enumerate() {
                    let separator = if index == 0 { " " } else { ", " };
                    write!(f, "{separator}{}", violation.field())?;
                }
                if *truncated {
                    f.write_str(", ...")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for WireRejection {}

/// Scan tuning for one call site.
#[derive(Debug, Default, Clone, Copy)]
pub struct ScanOptions<'a> {
    /// Legacy *reserved* fields that are tolerated. Unreserved unknown tags,
    /// and a reserved tag with another wire type, are always reported.
    pub allowed_reserved: &'a [ReservedException<'a>],
}

/// Validate `bytes` as an encoding of `descriptor` that uses only known
/// fields and enum values.
pub fn scan(
    descriptor: &MessageDescriptor,
    bytes: &[u8],
    options: ScanOptions<'_>,
) -> Result<(), WireRejection> {
    let mut scanner = Scanner {
        options,
        path: String::new(),
        violations: Vec::new(),
    };
    match scanner.message(descriptor, bytes, 0) {
        Ok(()) if scanner.violations.is_empty() => Ok(()),
        Ok(()) => Err(WireRejection::Violations {
            violations: scanner.violations,
            truncated: false,
        }),
        Err(Abort::Full) => Err(WireRejection::Violations {
            violations: scanner.violations,
            truncated: true,
        }),
        Err(Abort::Malformed(reason)) => Err(WireRejection::Malformed(reason)),
        Err(Abort::TooDeep) => Err(WireRejection::TooDeep),
    }
}

/// Validate `bytes` against the message named `full_name`.
///
/// # Panics
/// When `full_name` is not in the compiled descriptors. Call sites name
/// messages compiled into this binary.
pub fn scan_named(
    full_name: &str,
    bytes: &[u8],
    options: ScanOptions<'_>,
) -> Result<(), WireRejection> {
    let descriptor = message_descriptor(full_name)
        .unwrap_or_else(|| panic!("missing compiled descriptor for {full_name}"));
    scan(&descriptor, bytes, options)
}

enum Abort {
    Malformed(&'static str),
    TooDeep,
    /// [`MAX_VIOLATIONS`] reached and another violation was found.
    Full,
}

impl From<&'static str> for Abort {
    fn from(reason: &'static str) -> Self {
        Self::Malformed(reason)
    }
}

struct Scanner<'a> {
    options: ScanOptions<'a>,
    path: String,
    violations: Vec<FieldViolation>,
}

impl Scanner<'_> {
    fn message(
        &mut self,
        descriptor: &MessageDescriptor,
        input: &[u8],
        depth: usize,
    ) -> Result<(), Abort> {
        // Occurrence counters for repeated message fields, keyed by number.
        let mut occurrences: Vec<(u32, usize)> = Vec::new();
        let mut fields = FieldIter::new(input);
        while let Some(field) = fields.next_field()? {
            let Some(known) = descriptor.get_field(field.number) else {
                self.unknown_field(descriptor, field.number, field.wire_type)?;
                continue;
            };
            match known.kind() {
                Kind::Message(child) => {
                    expect_wire_type(field.wire_type, WIRE_LEN)?;
                    if depth >= MAX_DEPTH {
                        return Err(Abort::TooDeep);
                    }
                    let restore = self.path.len();
                    self.push_segment(descriptor, &known, &mut occurrences);
                    self.message(&child, field.value, depth + 1)?;
                    self.path.truncate(restore);
                }
                Kind::Enum(enum_descriptor) => match field.wire_type {
                    WIRE_VARINT => {
                        self.enum_value(descriptor, &known, &enum_descriptor, field.value)?;
                    }
                    WIRE_LEN if known.is_list() => {
                        let mut packed = field.value;
                        while !packed.is_empty() {
                            let (_, len) = read_varint(packed)?;
                            self.enum_value(descriptor, &known, &enum_descriptor, &packed[..len])?;
                            packed = &packed[len..];
                        }
                    }
                    _ => return Err("enum field has the wrong wire type".into()),
                },
                kind => {
                    let expected = scalar_wire_type(&kind);
                    let packed = known.is_list() && expected != WIRE_LEN;
                    if field.wire_type != expected && !(packed && field.wire_type == WIRE_LEN) {
                        return Err("scalar field has the wrong wire type".into());
                    }
                }
            }
        }
        Ok(())
    }

    fn unknown_field(
        &mut self,
        descriptor: &MessageDescriptor,
        tag: u32,
        wire_type: u8,
    ) -> Result<(), Abort> {
        let reserved = descriptor
            .reserved_ranges()
            .any(|range| range.contains(&tag));
        if reserved {
            let allowed = self.options.allowed_reserved.iter().any(|exception| {
                exception.tag == tag
                    && exception.wire_type == wire_type
                    && exception.message == descriptor.full_name()
            });
            if allowed {
                return Ok(());
            }
            return self.record(ViolationKind::ReservedField { tag });
        }
        self.record(ViolationKind::UnknownField { tag })
    }

    fn enum_value(
        &mut self,
        parent: &MessageDescriptor,
        field: &FieldDescriptor,
        enum_descriptor: &prost_reflect::EnumDescriptor,
        varint: &[u8],
    ) -> Result<(), Abort> {
        let (raw, _) = read_varint(varint)?;
        // Protobuf encodes int32 enum values as sign-extended varints; prost
        // truncates the same way.
        #[allow(clippy::cast_possible_truncation)]
        let value = raw as i32;
        if enum_descriptor.get_value(value).is_some() {
            return Ok(());
        }
        let restore = self.path.len();
        self.push_name(parent, field);
        let kind = ViolationKind::UnknownEnumValue {
            value: (!is_secret(field)).then_some(value),
        };
        let result = self.record(kind);
        self.path.truncate(restore);
        result
    }

    fn record(&mut self, kind: ViolationKind) -> Result<(), Abort> {
        if self.violations.len() == MAX_VIOLATIONS {
            return Err(Abort::Full);
        }
        self.violations.push(FieldViolation {
            path: self.path.clone(),
            kind,
        });
        Ok(())
    }

    /// Append the path segment for descending into message field `field`.
    fn push_segment(
        &mut self,
        parent: &MessageDescriptor,
        field: &FieldDescriptor,
        occurrences: &mut Vec<(u32, usize)>,
    ) {
        self.push_name(parent, field);
        if field.is_map() {
            self.path.push_str("[*]");
        } else if field.is_list() {
            let number = field.number();
            let index = if let Some((_, count)) = occurrences.iter_mut().find(|(n, _)| *n == number)
            {
                *count += 1;
                *count - 1
            } else {
                occurrences.push((number, 1));
                0
            };
            self.path.push('[');
            self.path.push_str(&index.to_string());
            self.path.push(']');
        }
    }

    fn push_name(&mut self, parent: &MessageDescriptor, field: &FieldDescriptor) {
        // A map value is addressed by its map field's `[*]` segment alone.
        if parent.is_map_entry() && field.number() == 2 {
            return;
        }
        if !self.path.is_empty() {
            self.path.push('.');
        }
        self.path.push_str(field.name());
    }
}

fn is_secret(field: &FieldDescriptor) -> bool {
    SECRET.as_ref().is_some_and(|extension| {
        let options = field.options();
        options.has_extension(extension) && options.get_extension(extension).as_bool() == Some(true)
    })
}

pub const WIRE_VARINT: u8 = 0;
pub const WIRE_FIXED64: u8 = 1;
pub const WIRE_LEN: u8 = 2;
pub const WIRE_FIXED32: u8 = 5;

fn scalar_wire_type(kind: &Kind) -> u8 {
    match kind {
        Kind::Double | Kind::Fixed64 | Kind::Sfixed64 => WIRE_FIXED64,
        Kind::Float | Kind::Fixed32 | Kind::Sfixed32 => WIRE_FIXED32,
        Kind::String | Kind::Bytes | Kind::Message(_) => WIRE_LEN,
        Kind::Int32
        | Kind::Int64
        | Kind::Uint32
        | Kind::Uint64
        | Kind::Sint32
        | Kind::Sint64
        | Kind::Bool
        | Kind::Enum(_) => WIRE_VARINT,
    }
}

fn expect_wire_type(actual: u8, expected: u8) -> Result<(), Abort> {
    if actual == expected {
        Ok(())
    } else {
        Err("message field has the wrong wire type".into())
    }
}

/// One encoded field: its key and the bytes of its value.
///
/// For length-delimited fields `value` excludes the length prefix; for the
/// other wire types it is the raw varint or fixed-width bytes. `raw` spans the
/// whole field including its key.
#[derive(Debug, Clone, Copy)]
pub struct WireField<'a> {
    pub number: u32,
    pub wire_type: u8,
    pub value: &'a [u8],
    pub raw: &'a [u8],
}

/// Iterator over the top-level fields of one encoded message.
pub struct FieldIter<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> FieldIter<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    pub fn next_field(&mut self) -> Result<Option<WireField<'a>>, &'static str> {
        if self.offset >= self.input.len() {
            return Ok(None);
        }
        let start = self.offset;
        let (key, key_len) = read_varint(&self.input[start..])?;
        let number = key >> 3;
        if number == 0 || number > MAX_FIELD_NUMBER {
            return Err("invalid field number");
        }
        let number = u32::try_from(number).map_err(|_| "invalid field number")?;
        let wire_type = (key & 7).to_le_bytes()[0];
        let value_start = start + key_len;
        let rest = &self.input[value_start..];
        let (value_offset, value_len) = match wire_type {
            WIRE_VARINT => (0, read_varint(rest)?.1),
            WIRE_FIXED64 => (0, 8),
            WIRE_LEN => {
                let (len, prefix_len) = read_varint(rest)?;
                let len = usize::try_from(len).map_err(|_| "length overflow")?;
                (prefix_len, len)
            }
            WIRE_FIXED32 => (0, 4),
            _ => return Err("unsupported wire type"),
        };
        let value_begin = value_start + value_offset;
        let end = value_begin
            .checked_add(value_len)
            .filter(|end| *end <= self.input.len())
            .ok_or("truncated field")?;
        self.offset = end;
        Ok(Some(WireField {
            number,
            wire_type,
            value: &self.input[value_begin..end],
            raw: &self.input[start..end],
        }))
    }
}

/// The embedded message at field `number` of an encoded message, merged
/// across every occurrence in wire order, or `None` when it is absent.
///
/// Protobuf merges repeated occurrences of an embedded message field, so a
/// reader that keeps only one occurrence can lose restrictions in another.
pub fn merged_embedded(payload: &[u8], number: u32) -> Result<Option<Vec<u8>>, WireRejection> {
    let mut merged: Option<Vec<u8>> = None;
    let mut fields = FieldIter::new(payload);
    while let Some(field) = fields.next_field().map_err(WireRejection::Malformed)? {
        if field.number != number {
            continue;
        }
        if field.wire_type != WIRE_LEN {
            return Err(WireRejection::Malformed(
                "message field has the wrong wire type",
            ));
        }
        merged
            .get_or_insert_with(Vec::new)
            .extend_from_slice(field.value);
    }
    Ok(merged)
}

pub fn read_varint(input: &[u8]) -> Result<(u64, usize), &'static str> {
    let mut value = 0u64;
    for (index, byte) in input.iter().copied().take(10).enumerate() {
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Ok((value, index + 1));
        }
    }
    Err("invalid varint")
}

pub fn write_varint(output: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        output.push(value.to_le_bytes()[0] | 0x80);
        value >>= 7;
    }
    output.push(value.to_le_bytes()[0]);
}

pub fn write_len_field(output: &mut Vec<u8>, number: u32, payload: &[u8]) {
    write_varint(output, (u64::from(number) << 3) | u64::from(WIRE_LEN));
    write_varint(output, payload.len() as u64);
    output.extend_from_slice(payload);
}

#[cfg(test)]
mod tests;
