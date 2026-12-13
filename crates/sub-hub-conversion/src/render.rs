//! Keep-pass and closed adapter dispatch shared by every Client Format Adapter.
//!
//! This module owns Keep-pass, Target dispatch, the request-wide output limit,
//! and builtin (config-less) orchestration. Adapter spelling lives in
//! [`spelling`].

mod spelling;

pub(crate) use spelling::{
    WalkedGroupItem, encode_hex, hysteria2_has_gecko, hysteria2_has_pin, hysteria2_official_ports,
    hysteria2_singbox_ports, is_reserved_tag, is_safe_field, plain_group_tag, plain_node_tag,
    policy_member_token, probe_url_or_default, reality_public_key_base64, reality_short_id_hex,
    reject_when_empty, render_fingerprint, render_host_bracketed, render_host_plain,
    reserved_group_tag, reserved_node_tag, serialize_bounded, serialize_pretty_json,
    shadowsocks_method, shadowsocks_password, shared_probe_url, spell_rule, walk_group_members,
};

use std::fmt;

use crate::{
    OutputTarget,
    egern::render_egern_from_policy_v1,
    loon::render_loon_from_policy_v1,
    mihomo::render_mihomo_from_policy_v1,
    node::ProxyNode,
    node_name::{NamedNodeOccurrence, NamedSubscriptionSources, NodeNameError, resolve_node_names},
    policy::{
        CompiledPolicyV1, CompiledRuleV1, RuleMatcherV1, UnexpandedSubscriptionV1,
        compile_builtin_policy_v1, unexpanded_from_urls,
    },
    quanx::render_quanx_from_policy_v1,
    singbox::render_singbox_from_policy_v1,
    skip::SkipCountsV1,
    subscription_source::ParsedSubscriptionSources,
    surge::render_surge_from_policy_v1,
};

/// Request-wide serialized output limit shared by every target adapter.
pub(crate) const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// Closed policy-render error shared by every `render_*_from_policy_v1` adapter entry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdapterRenderError {
    NoValidNodes {
        capability_skips: u32,
        name_skips: u32,
    },
    OutputTooLarge {
        limit_bytes: usize,
    },
    Internal,
}

impl fmt::Debug for AdapterRenderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoValidNodes {
                capability_skips,
                name_skips,
            } => formatter
                .debug_struct("NoValidNodes")
                .field("capability_skips", capability_skips)
                .field("name_skips", name_skips)
                .finish(),
            Self::OutputTooLarge { limit_bytes } => formatter
                .debug_struct("OutputTooLarge")
                .field("limit_bytes", limit_bytes)
                .finish(),
            Self::Internal => formatter.write_str("Internal"),
        }
    }
}

/// A rendered target document plus per-target capability accounting.
pub(crate) struct RenderedTargetV1 {
    pub(crate) bytes: Vec<u8>,
    /// Nodes that were accepted upstream but dropped by this target's
    /// protocol/transport capability filter.
    pub(crate) capability_skips: u32,
    /// Parse-accepted nodes dropped because the allocated name is reserved
    /// or unrepresentable on this target.
    pub(crate) name_skips: u32,
    /// URL-REGEX matchers this adapter omitted from the document.
    pub(crate) omitted_url_regex: u8,
}

impl RenderedTargetV1 {
    pub(crate) fn from_parts(bytes: Vec<u8>, kept: &KeptNodes, omitted_url_regex: u8) -> Self {
        Self {
            bytes,
            capability_skips: kept.capability_skips,
            name_skips: kept.name_skips,
            omitted_url_regex,
        }
    }
}

impl fmt::Debug for RenderedTargetV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RenderedTargetV1")
            .field("bytes", &"[REDACTED]")
            .field("bytes_len", &self.bytes.len())
            .field("capability_skips", &self.capability_skips)
            .field("name_skips", &self.name_skips)
            .field("omitted_url_regex", &self.omitted_url_regex)
            .finish()
    }
}

/// Keep-pass document: target bytes plus skip and omitted URL-REGEX counts.
pub struct RenderedConfig {
    bytes: Vec<u8>,
    skips: SkipCountsV1,
    omitted_url_regex: u8,
}

impl RenderedConfig {
    pub(crate) const fn from_parts(
        bytes: Vec<u8>,
        skips: SkipCountsV1,
        omitted_url_regex: u8,
    ) -> Self {
        Self {
            bytes,
            skips,
            omitted_url_regex,
        }
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    #[must_use]
    pub const fn skip_counts(&self) -> SkipCountsV1 {
        self.skips
    }

    /// URL-REGEX matchers omitted by Keep-pass. No remote config is always 0.
    #[must_use]
    pub const fn omitted_url_regex(&self) -> u8 {
        self.omitted_url_regex
    }
}

impl fmt::Debug for RenderedConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RenderedConfig")
            .field("bytes", &"[REDACTED]")
            .field("bytes_len", &self.bytes.len())
            .field("skips", &self.skips)
            .field("omitted_url_regex", &self.omitted_url_regex)
            .finish()
    }
}

/// Closed Keep-pass failure shared by No remote config and Rule frontend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConversionRenderError {
    ConversionLimit,
    NoValidNodes { skips: SkipCountsV1 },
    Internal,
}

impl ConversionRenderError {
    fn from_adapter(error: AdapterRenderError, parse: u32) -> Self {
        match error {
            AdapterRenderError::NoValidNodes {
                capability_skips,
                name_skips,
            } => Self::NoValidNodes {
                skips: SkipCountsV1 {
                    parse,
                    capability: capability_skips,
                    name: name_skips,
                },
            },
            AdapterRenderError::OutputTooLarge { .. } => Self::ConversionLimit,
            AdapterRenderError::Internal => Self::Internal,
        }
    }
}

impl fmt::Display for ConversionRenderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConversionLimit => formatter.write_str("conversion resource limit exceeded"),
            Self::NoValidNodes { .. } => formatter.write_str("no valid nodes"),
            Self::Internal => formatter.write_str("internal conversion error"),
        }
    }
}

impl std::error::Error for ConversionRenderError {}

/// Signature shared by the five per-target policy renderers.
pub(crate) type RenderFromPolicyFn =
    fn(&[&ProxyNode], &CompiledPolicyV1, usize) -> Result<RenderedTargetV1, AdapterRenderError>;

/// Whether a named, parse-accepted node is kept by one target adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeKeep {
    Name,
    Capability,
}

/// Keep accounting for one target adapter's encode pass.
#[derive(Debug)]
pub(crate) struct KeptNodes {
    pub(crate) capability_skips: u32,
    pub(crate) name_skips: u32,
}

impl KeptNodes {
    /// Keep-pass accounting: Name and Capability skips.
    pub(crate) fn from_encoded<T>(
        results: impl IntoIterator<Item = Result<T, NodeKeep>>,
    ) -> Result<(Self, Vec<T>), AdapterRenderError> {
        let mut items = Vec::new();
        let mut capability_skips = 0_u32;
        let mut name_skips = 0_u32;
        for result in results {
            match result {
                Ok(item) => items.push(item),
                Err(NodeKeep::Name) => name_skips = name_skips.saturating_add(1),
                Err(NodeKeep::Capability) => capability_skips = capability_skips.saturating_add(1),
            }
        }
        if items.is_empty() {
            Err(AdapterRenderError::NoValidNodes {
                capability_skips,
                name_skips,
            })
        } else {
            Ok((
                Self {
                    capability_skips,
                    name_skips,
                },
                items,
            ))
        }
    }

    /// Encode once: keep classification is the encoder's failure mode.
    pub(crate) fn encode<'a, T>(
        named_nodes: &[&'a ProxyNode],
        mut encode: impl FnMut(&'a ProxyNode) -> Result<T, NodeKeep>,
    ) -> Result<(Self, Vec<T>), AdapterRenderError> {
        Self::from_encoded(named_nodes.iter().copied().map(&mut encode))
    }

    /// Empty encode is allowed when the policy still has unexpanded subscriptions.
    pub(crate) fn encode_or_unexpanded<'a, T>(
        named_nodes: &[&'a ProxyNode],
        policy: &CompiledPolicyV1,
        encode: impl FnMut(&'a ProxyNode) -> Result<T, NodeKeep>,
    ) -> Result<(Self, Vec<T>), AdapterRenderError> {
        if named_nodes.is_empty() && !policy.unexpanded_subscriptions().is_empty() {
            Ok((
                Self {
                    capability_skips: 0,
                    name_skips: 0,
                },
                Vec::new(),
            ))
        } else {
            Self::encode(named_nodes, encode)
        }
    }
}

/// Keep-pass plus tag unzip shared by text/JSON adapters that encode `(tag, item)`.
pub(crate) fn keep_tagged<'a, T>(
    named_nodes: &[&'a ProxyNode],
    encode: impl FnMut(&'a ProxyNode) -> Result<(String, T), NodeKeep>,
) -> Result<(KeptNodes, Vec<String>, Vec<T>), AdapterRenderError> {
    Ok(unzip_tagged(KeptNodes::encode(named_nodes, encode)?))
}

/// [`keep_tagged`] that allows zero encoded nodes when unexpanded remotes exist.
pub(crate) fn keep_tagged_or_unexpanded<'a, T>(
    named_nodes: &[&'a ProxyNode],
    policy: &CompiledPolicyV1,
    encode: impl FnMut(&'a ProxyNode) -> Result<(String, T), NodeKeep>,
) -> Result<(KeptNodes, Vec<String>, Vec<T>), AdapterRenderError> {
    Ok(unzip_tagged(KeptNodes::encode_or_unexpanded(
        named_nodes,
        policy,
        encode,
    )?))
}

fn unzip_tagged<T>(encoded: (KeptNodes, Vec<(String, T)>)) -> (KeptNodes, Vec<String>, Vec<T>) {
    let (kept, encoded) = encoded;
    let mut tags = Vec::with_capacity(encoded.len());
    let mut items = Vec::with_capacity(encoded.len());
    for (tag, item) in encoded {
        tags.push(tag);
        items.push(item);
    }
    (kept, tags, items)
}

/// Tag then capability: the `encode_node` shape shared by text/JSON adapters.
pub(crate) fn keep_named<'a, T>(
    tag: Option<&'a str>,
    encode: impl FnOnce(&'a str) -> Option<T>,
) -> Result<(String, T), NodeKeep> {
    let Some(tag) = tag else {
        return Err(NodeKeep::Name);
    };
    encode(tag)
        .map(|item| (tag.to_owned(), item))
        .ok_or(NodeKeep::Capability)
}

pub(crate) fn render_fn(target: OutputTarget) -> RenderFromPolicyFn {
    match target {
        OutputTarget::Mihomo => render_mihomo_from_policy_v1,
        OutputTarget::Quanx => render_quanx_from_policy_v1,
        OutputTarget::Singbox => render_singbox_from_policy_v1,
        OutputTarget::Loon => render_loon_from_policy_v1,
        OutputTarget::Egern => render_egern_from_policy_v1,
        OutputTarget::Surge => render_surge_from_policy_v1,
    }
}

pub(crate) fn accepted_nodes(named: &NamedSubscriptionSources) -> Vec<&ProxyNode> {
    named
        .occurrences()
        .iter()
        .filter_map(|occurrence| match occurrence {
            NamedNodeOccurrence::Accepted { node, .. } => Some(node.as_ref()),
            NamedNodeOccurrence::Rejected { .. } => None,
        })
        .collect()
}

/// How one compiled rule enters a target document.
pub(crate) enum SpelledRule<T> {
    /// A line or object the document keeps.
    Keep(T),
    /// This target does not spell URL-REGEX. Keep-pass counts the omission.
    OmitUrlRegex,
    /// The rule is absent from this document and is not an omitted URL-REGEX.
    Drop,
}

/// A rule this target could not spell.
///
/// URL-REGEX still counts as a Keep-pass omission. Every other matcher is dropped.
#[must_use]
pub(crate) fn unspelled<T>(rule: &CompiledRuleV1) -> SpelledRule<T> {
    if matches!(rule.matcher(), RuleMatcherV1::UrlRegex(_)) {
        SpelledRule::OmitUrlRegex
    } else {
        SpelledRule::Drop
    }
}

/// Adapter spelling of compiled rules.
///
/// [`SpelledRule::OmitUrlRegex`] is valid only for a URL-REGEX matcher.
/// [`SpelledRule::Drop`] is not valid for URL-REGEX: that matcher is kept or omitted.
pub(crate) fn map_compiled_rules<T>(
    rules: &[CompiledRuleV1],
    mut spell: impl FnMut(&CompiledRuleV1) -> Result<SpelledRule<T>, AdapterRenderError>,
) -> Result<(Vec<T>, u8), AdapterRenderError> {
    let mut items = Vec::with_capacity(rules.len());
    let mut omitted_url_regex = 0_u8;
    for rule in rules {
        match spell(rule)? {
            SpelledRule::Keep(item) => items.push(item),
            SpelledRule::OmitUrlRegex => {
                if !matches!(rule.matcher(), RuleMatcherV1::UrlRegex(_)) {
                    return Err(AdapterRenderError::Internal);
                }
                omitted_url_regex = omitted_url_regex.saturating_add(1);
            }
            SpelledRule::Drop => {
                if matches!(rule.matcher(), RuleMatcherV1::UrlRegex(_)) {
                    return Err(AdapterRenderError::Internal);
                }
            }
        }
    }
    Ok((items, omitted_url_regex))
}

pub(crate) fn bounded_text(
    body: String,
    limit_bytes: usize,
    kept: &KeptNodes,
    omitted_url_regex: u8,
) -> Result<RenderedTargetV1, AdapterRenderError> {
    if body.len() > limit_bytes {
        return Err(AdapterRenderError::OutputTooLarge { limit_bytes });
    }
    Ok(RenderedTargetV1::from_parts(
        body.into_bytes(),
        kept,
        omitted_url_regex,
    ))
}

/// QuanX/Loon INI tail: optional leading stanza plus named line lists, then
/// the Keep-pass byte bound. Headings and the leading stanza are adapter
/// spelling; this only joins sections with a blank line between them.
pub(crate) fn bounded_text_sections(
    leading: &str,
    sections: &[(&str, &[String])],
    limit_bytes: usize,
    kept: &KeptNodes,
    omitted_url_regex: u8,
) -> Result<RenderedTargetV1, AdapterRenderError> {
    let mut body = String::from(leading);
    for (index, (heading, lines)) in sections.iter().enumerate() {
        if index > 0 {
            body.push('\n');
        }
        body.push_str(heading);
        body.push('\n');
        for line in *lines {
            body.push_str(line);
            body.push('\n');
        }
    }
    bounded_text(body, limit_bytes, kept, omitted_url_regex)
}

/// Shared tail of No remote config and Rule frontend: named nodes + policy → document.
pub(crate) fn render_named_policy(
    named: &NamedSubscriptionSources,
    policy: &CompiledPolicyV1,
    target: OutputTarget,
    limit_bytes: usize,
) -> Result<RenderedConfig, ConversionRenderError> {
    render_named_policy_with(named, policy, render_fn(target), limit_bytes)
}

fn render_named_policy_with(
    named: &NamedSubscriptionSources,
    policy: &CompiledPolicyV1,
    render: RenderFromPolicyFn,
    limit_bytes: usize,
) -> Result<RenderedConfig, ConversionRenderError> {
    let parse = named.parse_skip_count();
    let nodes = accepted_nodes(named);
    if nodes.is_empty() && policy.unexpanded_subscriptions().is_empty() {
        return Err(ConversionRenderError::NoValidNodes {
            skips: SkipCountsV1::parse_only(parse),
        });
    }
    match render(&nodes, policy, limit_bytes) {
        Ok(rendered) => Ok(RenderedConfig::from_parts(
            rendered.bytes,
            SkipCountsV1 {
                parse,
                capability: rendered.capability_skips,
                name: rendered.name_skips,
            },
            rendered.omitted_url_regex,
        )),
        Err(error) => Err(ConversionRenderError::from_adapter(error, parse)),
    }
}

/// Named nodes plus the unexpanded remotes whose host tags were occupied
/// during naming. Keep-pass and Rule frontend share this pairing so
/// subscription URLs stay off [`NamedSubscriptionSources`].
pub(crate) struct OccupiedSources {
    named: NamedSubscriptionSources,
    unexpanded: Vec<UnexpandedSubscriptionV1>,
}

impl OccupiedSources {
    pub(crate) fn named(&self) -> &NamedSubscriptionSources {
        &self.named
    }

    pub(crate) fn unexpanded(&self) -> &[UnexpandedSubscriptionV1] {
        &self.unexpanded
    }
}

/// Occupies unexpanded HTTPS host tags, then names nodes.
pub(crate) fn occupy_named_sources(
    parsed: ParsedSubscriptionSources,
    group_names: &[&str],
) -> Result<OccupiedSources, NodeNameError> {
    let unexpanded = unexpanded_from_urls(&parsed.unexpanded_https, group_names);
    let reserved: Vec<&str> = unexpanded
        .iter()
        .map(UnexpandedSubscriptionV1::name)
        .collect();
    let named = resolve_node_names(parsed, group_names, &reserved)?;
    Ok(OccupiedSources { named, unexpanded })
}

pub(crate) fn render_builtin_v1(
    parsed: ParsedSubscriptionSources,
    target: OutputTarget,
) -> Result<RenderedConfig, ConversionRenderError> {
    render_builtin_with_limit(parsed, render_fn(target), MAX_OUTPUT_BYTES)
}

/// Occupies remotes, names the accepted nodes, compiles the builtin topology,
/// and renders one target.
pub(crate) fn render_builtin_with_limit(
    parsed: ParsedSubscriptionSources,
    render: RenderFromPolicyFn,
    limit_bytes: usize,
) -> Result<RenderedConfig, ConversionRenderError> {
    let occupied = occupy_named_sources(parsed, &["PROXY", "AUTO"])
        .map_err(|_| ConversionRenderError::Internal)?;
    let policy =
        compile_builtin_policy_v1(&accepted_nodes(occupied.named()), occupied.unexpanded());
    render_named_policy_with(occupied.named(), &policy, render, limit_bytes)
}

#[cfg(test)]
mod tests {
    use super::AdapterRenderError;

    #[test]
    fn keep_pass_counts_name_and_capability_and_rejects_all_dropped() {
        use super::{KeptNodes, NodeKeep, keep_named};

        let (kept, items) = KeptNodes::from_encoded([
            Ok("a"),
            Err(NodeKeep::Name),
            Err(NodeKeep::Capability),
            Ok("b"),
        ])
        .expect("two nodes survive");
        assert_eq!(items, ["a", "b"]);
        assert_eq!(kept.name_skips, 1);
        assert_eq!(kept.capability_skips, 1);

        assert_eq!(
            KeptNodes::from_encoded([Err::<&str, _>(NodeKeep::Name), Err(NodeKeep::Capability)])
                .unwrap_err(),
            AdapterRenderError::NoValidNodes {
                capability_skips: 1,
                name_skips: 1,
            }
        );
        assert_eq!(keep_named(None, |_| Some(1)), Err(NodeKeep::Name));
        assert_eq!(
            keep_named(Some("tag"), |_| None::<u8>),
            Err(NodeKeep::Capability)
        );
        assert_eq!(
            keep_named(Some("tag"), |tag| Some(tag.len())),
            Ok(("tag".to_owned(), 3))
        );
    }

    #[test]
    fn encode_or_unexpanded_allows_empty_nodes_only_with_remote_refs() {
        use crate::node::ProxyNode;
        use crate::policy::{CompiledPolicyV1, unexpanded_from_urls};

        use super::KeptNodes;

        let empty =
            CompiledPolicyV1::with_remotes(Vec::new(), Vec::new(), 0, Vec::new(), Vec::new());
        assert_eq!(
            KeptNodes::encode_or_unexpanded(&[] as &[&ProxyNode], &empty, |_| Ok("x")).unwrap_err(),
            AdapterRenderError::NoValidNodes {
                capability_skips: 0,
                name_skips: 0,
            }
        );

        let with_remote = CompiledPolicyV1::with_remotes(
            Vec::new(),
            Vec::new(),
            0,
            unexpanded_from_urls(&["https://sub.example/list".to_owned()], &[]),
            Vec::new(),
        );
        let (kept, items) = KeptNodes::encode_or_unexpanded(
            &[] as &[&ProxyNode],
            &with_remote,
            |_: &ProxyNode| -> Result<&str, super::NodeKeep> { panic!("encode must not run") },
        )
        .expect("unexpanded remotes may encode zero nodes");
        assert!(items.is_empty());
        assert_eq!(kept.capability_skips, 0);
        assert_eq!(kept.name_skips, 0);
    }

    #[test]
    fn map_compiled_rules_counts_omitted_url_regex() {
        use crate::policy::{CompiledRuleV1, PolicyMemberV1, RuleMatcherV1};

        use super::{SpelledRule, map_compiled_rules};

        let rules = [
            CompiledRuleV1::new(RuleMatcherV1::Match, PolicyMemberV1::Direct),
            CompiledRuleV1::new(
                RuleMatcherV1::UrlRegex("a".to_owned()),
                PolicyMemberV1::Direct,
            ),
            CompiledRuleV1::new(
                RuleMatcherV1::UrlRegex("b".to_owned()),
                PolicyMemberV1::Reject,
            ),
            CompiledRuleV1::new(
                RuleMatcherV1::Domain("x.example".to_owned()),
                PolicyMemberV1::Reject,
            ),
        ];
        let (items, omitted) = map_compiled_rules(&rules, |rule| {
            Ok(match rule.matcher() {
                RuleMatcherV1::UrlRegex(_) => SpelledRule::OmitUrlRegex,
                _ => SpelledRule::Keep(()),
            })
        })
        .expect("spell");
        assert_eq!(items.len(), 2);
        assert_eq!(omitted, 2);
    }

    #[test]
    fn map_compiled_rules_rejects_omit_unless_url_regex() {
        use crate::policy::{CompiledRuleV1, PolicyMemberV1, RuleMatcherV1};

        use super::{AdapterRenderError, SpelledRule, map_compiled_rules};

        let rules = [CompiledRuleV1::new(
            RuleMatcherV1::Match,
            PolicyMemberV1::Direct,
        )];
        let error = map_compiled_rules(&rules, |_| Ok(SpelledRule::OmitUrlRegex::<()>))
            .expect_err("omit is only for URL-REGEX");
        assert_eq!(error, AdapterRenderError::Internal);
    }

    #[test]
    fn map_compiled_rules_rejects_drop_on_url_regex() {
        use crate::policy::{CompiledRuleV1, PolicyMemberV1, RuleMatcherV1};

        use super::{AdapterRenderError, SpelledRule, map_compiled_rules};

        let rules = [CompiledRuleV1::new(
            RuleMatcherV1::UrlRegex("a".to_owned()),
            PolicyMemberV1::Direct,
        )];
        let error = map_compiled_rules(&rules, |_| Ok(SpelledRule::Drop::<()>))
            .expect_err("URL-REGEX is kept or omitted");
        assert_eq!(error, AdapterRenderError::Internal);
    }

    #[test]
    fn unspelled_counts_url_regex_and_drops_match() {
        use crate::policy::{CompiledRuleV1, PolicyMemberV1, RuleMatcherV1};

        use super::{map_compiled_rules, unspelled};

        let rules = [
            CompiledRuleV1::new(
                RuleMatcherV1::UrlRegex("a".to_owned()),
                PolicyMemberV1::Direct,
            ),
            CompiledRuleV1::new(RuleMatcherV1::Match, PolicyMemberV1::Direct),
        ];
        let (items, omitted) =
            map_compiled_rules(&rules, |rule| Ok(unspelled::<()>(rule))).expect("spell");
        assert!(items.is_empty());
        assert_eq!(omitted, 1);
    }
}
