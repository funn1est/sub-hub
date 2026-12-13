//! Share-URI scheme dispatch. Protocol parse lives beside the Node IR.

#[cfg(test)]
mod tests;

use super::{
    InvalidNodeReason, NodeRejection, ProxyNodeDraft, UnsupportedCapability, hysteria2,
    shadowsocks, trojan, tuic, vless, vmess,
};

struct Scheme {
    name: &'static str,
    parse: fn(&str) -> Result<ProxyNodeDraft, NodeRejection>,
}

const SCHEMES: &[Scheme] = &[
    Scheme {
        name: "vless",
        parse: vless::parse,
    },
    Scheme {
        name: "ss",
        parse: shadowsocks::parse,
    },
    Scheme {
        name: "trojan",
        parse: trojan::parse,
    },
    Scheme {
        name: "vmess",
        parse: vmess::parse,
    },
    Scheme {
        name: "hysteria2",
        parse: hysteria2::parse,
    },
    Scheme {
        name: "hy2",
        parse: hysteria2::parse,
    },
    Scheme {
        name: "tuic",
        parse: tuic::parse,
    },
];

pub(crate) fn parse_share_uri(input: &str) -> Result<ProxyNodeDraft, NodeRejection> {
    if input.trim() != input {
        return Err(NodeRejection::Invalid(InvalidNodeReason::Uri));
    }
    let Some((scheme, payload)) = input.split_once("://") else {
        return Err(NodeRejection::Invalid(InvalidNodeReason::Uri));
    };
    if let Some(entry) = SCHEMES.iter().find(|entry| entry.name == scheme) {
        return (entry.parse)(payload);
    }
    if payload.is_empty()
        || !is_valid_scheme(scheme)
        || SCHEMES
            .iter()
            .any(|entry| entry.name.eq_ignore_ascii_case(scheme))
    {
        Err(NodeRejection::Invalid(InvalidNodeReason::Uri))
    } else {
        Err(NodeRejection::Unsupported(UnsupportedCapability::Protocol))
    }
}

fn is_valid_scheme(input: &str) -> bool {
    let mut bytes = input.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}
