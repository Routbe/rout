//! Incremental-update object diff + anti-shadow classification.
//!
//! [`crate::pdfxref`] resolves every revision's object map;
//! this layer answers the question a signature verifier must
//! ask about everything after the signed revision: *what
//! exactly changed, and is any of it rendered content?*
//!
//! Objects are role-tagged by traversing the document graph
//! from the catalog in each snapshot (catalog, pages tree,
//! page, page content, annotations, AcroForm/fields, signature
//! dictionary, metadata, name trees, embedded files,
//! JavaScript, optional content, outlines, structure tree,
//! DSS). A change between two snapshots is then classified by
//! the roles of the object it touches — a modified page-content
//! stream, an added annotation and a DSS update are different
//! classes with different verdicts, not one undifferentiated
//! "trailing bytes" error.
//!
//! Policies:
//! - [`Policy::Strict`]: any post-signature change denies.
//! - [`Policy::AllowDss`]: only DSS (Document Security Store,
//!   PAdES LTV) changes are allowed — DSS object additions/
//!   modifications, objects reachable only through the DSS, and
//!   a catalog change whose only changed key is `/DSS`.
//!   Everything else denies, with the full classified list.
//!
//! Also reported: definitions shadowed *before* signing (an
//! object redefined across pre-signature revisions — the signed
//! bytes cover the final definition, but a verifier should see
//! that earlier content was hidden), generation-bump reuse of
//! freed numbers, repacking into/out of object streams with
//! identical content (not a content change), trailer changes,
//! and unaccounted (orphan) byte ranges from the xref layer.
//!
//! Attribution: ROUT / Delplanche.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::pdfxref::{Document, IndirectObject, Object, ObjectSource};

pub mod role {
    pub const CATALOG: u32 = 1 << 0;
    pub const PAGES: u32 = 1 << 1;
    pub const PAGE: u32 = 1 << 2;
    pub const PAGE_CONTENT: u32 = 1 << 3;
    pub const RESOURCES: u32 = 1 << 4;
    pub const FONT: u32 = 1 << 5;
    pub const XOBJECT: u32 = 1 << 6;
    pub const ANNOTATION: u32 = 1 << 7;
    pub const ACRO_FORM: u32 = 1 << 8;
    pub const FORM_FIELD: u32 = 1 << 9;
    pub const SIG_DICT: u32 = 1 << 10;
    pub const METADATA: u32 = 1 << 11;
    pub const NAMES: u32 = 1 << 12;
    pub const EMBEDDED_FILES: u32 = 1 << 13;
    pub const JAVASCRIPT: u32 = 1 << 14;
    pub const OPTIONAL_CONTENT: u32 = 1 << 15;
    pub const OUTLINES: u32 = 1 << 16;
    pub const STRUCT_TREE: u32 = 1 << 17;
    pub const DSS: u32 = 1 << 18;
    pub const ACTION: u32 = 1 << 19;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Removed,
    Modified,
    /// Same content hash, different generation.
    GenerationBump,
    /// Same content hash, plain ↔ object-stream repacking.
    Repacked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Catalog,
    PagesTree,
    Page,
    PageContent,
    Annotation,
    AcroForm,
    FormField,
    SigDict,
    Metadata,
    Names,
    EmbeddedFiles,
    JavaScript,
    OptionalContent,
    Outlines,
    StructTree,
    Dss,
    Action,
    Resources,
    Font,
    XObject,
    /// Object-stream container: constituent objects are diffed
    /// individually, so container changes alone are not content
    /// changes.
    Container,
    Unknown,
}

impl Class {
    pub(crate) fn from_roles(roles: u32) -> Class {
        // Priority order: the most security-relevant role wins,
        // so an object reachable as both DSS data and page
        // content classifies as page content.
        const ORDER: &[(u32, Class)] = &[
            (role::SIG_DICT, Class::SigDict),
            (role::PAGE_CONTENT, Class::PageContent),
            (role::JAVASCRIPT, Class::JavaScript),
            (role::ACTION, Class::Action),
            (role::ANNOTATION, Class::Annotation),
            (role::CATALOG, Class::Catalog),
            (role::PAGE, Class::Page),
            (role::PAGES, Class::PagesTree),
            (role::ACRO_FORM, Class::AcroForm),
            (role::FORM_FIELD, Class::FormField),
            (role::EMBEDDED_FILES, Class::EmbeddedFiles),
            (role::OPTIONAL_CONTENT, Class::OptionalContent),
            (role::METADATA, Class::Metadata),
            (role::NAMES, Class::Names),
            (role::OUTLINES, Class::Outlines),
            (role::STRUCT_TREE, Class::StructTree),
            (role::XOBJECT, Class::XObject),
            (role::FONT, Class::Font),
            (role::RESOURCES, Class::Resources),
            (role::DSS, Class::Dss),
        ];
        for &(bit, class) in ORDER {
            if roles & bit != 0 {
                return class;
            }
        }
        Class::Unknown
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub num: u32,
    pub kind: ChangeKind,
    pub class: Class,
    pub roles: u32,
    /// Top-level dictionary keys whose values differ (for
    /// dict/stream objects); empty for non-dicts.
    pub keys_changed: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    Strict,
    AllowDss,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Classified changes per revision transition
    /// (`transitions[i]` is revision i → i+1).
    pub transitions: Vec<Vec<Change>>,
    /// Objects redefined with different content in a later
    /// revision (shadowed earlier definitions), as
    /// (object number, revision that shadowed it).
    pub shadowed_definitions: Vec<(u32, usize)>,
    /// Unaccounted byte ranges (orphan objects / hidden bytes).
    pub unaccounted: Vec<(usize, usize)>,
    /// Trailer Root/Info/ID changes per transition.
    pub trailer_changes: Vec<Vec<&'static [u8]>>,
    /// Object numbers that look like signature dictionaries in
    /// the latest snapshot.
    pub signature_objects: Vec<u32>,
}

fn is_sig_dict(obj: &Object<'_>) -> bool {
    obj.dict_get(b"ByteRange").is_some()
        && obj.dict_get(b"Contents").is_some()
        && (obj.type_name() == Some(b"Sig".as_slice()) || obj.dict_get(b"Filter").is_some())
}

/// Role-tag every object reachable from the catalog in one
/// snapshot. Bounded traversal; unreachable objects get no role
/// (class Unknown) — which is itself a signal when they change.
pub fn assign_roles(
    snapshot: &BTreeMap<u32, IndirectObject<'_>>,
    root: (u32, u16),
) -> BTreeMap<u32, u32> {
    let mut roles: BTreeMap<u32, u32> = BTreeMap::new();
    // Worklist of (object number, role to apply). Applying a new
    // role re-queues the object so its children inherit context.
    let mut work: Vec<(u32, u32)> = alloc::vec![(root.0, role::CATALOG)];
    let mut steps = 0usize;
    while let Some((num, r)) = work.pop() {
        steps += 1;
        if steps > 200_000 {
            break;
        }
        let entry = roles.entry(num).or_insert(0);
        if *entry & r != 0 {
            continue;
        }
        *entry |= r;
        let Some(indirect) = snapshot.get(&num) else {
            continue;
        };
        let obj = &indirect.object;
        if is_sig_dict(obj) {
            work.push((num, role::SIG_DICT));
        }
        let Some(dict) = obj.as_dict() else {
            continue;
        };
        for (key, value) in dict {
            let child_role = child_role_for(r, key.as_slice(), obj);
            collect_refs(value, child_role, &mut work);
        }
    }
    roles
}

fn child_role_for(parent_role: u32, key: &[u8], _parent: &Object<'_>) -> u32 {
    // Name-tree / DSS / structure subtrees: structural keys
    // inherit the subtree role instead of resetting it (a
    // /Names array inside the JavaScript name tree is still
    // JavaScript).
    if parent_role
        & (role::JAVASCRIPT | role::EMBEDDED_FILES | role::DSS | role::STRUCT_TREE | role::OUTLINES)
        != 0
        && matches!(
            key,
            b"Names" | b"Kids" | b"First" | b"Next" | b"Prev" | b"Parent" | b"Limits"
        )
    {
        return parent_role;
    }
    match key {
        b"Pages" => role::PAGES,
        b"Kids" if parent_role & role::PAGES != 0 => role::PAGE,
        b"Kids" if parent_role & (role::FORM_FIELD | role::ACRO_FORM) != 0 => role::FORM_FIELD,
        b"Contents" if parent_role & role::PAGE != 0 => role::PAGE_CONTENT,
        b"Annots" => role::ANNOTATION,
        b"AcroForm" => role::ACRO_FORM,
        b"Fields" => role::FORM_FIELD,
        b"Metadata" => role::METADATA,
        b"Names" => role::NAMES,
        b"EmbeddedFiles" => role::EMBEDDED_FILES,
        b"JavaScript" => role::JAVASCRIPT,
        b"OCProperties" => role::OPTIONAL_CONTENT,
        b"Outlines" => role::OUTLINES,
        b"StructTreeRoot" => role::STRUCT_TREE,
        b"DSS" => role::DSS,
        b"OpenAction" | b"AA" | b"A" | b"PA" => role::ACTION,
        b"Resources" => role::RESOURCES,
        b"Font" => role::FONT,
        b"XObject" => role::XOBJECT,
        b"AP" => role::XOBJECT,
        // Inherit the parent's context for structural keys
        // (name-tree Kids/Names, DSS subtrees, field values...),
        // except the catalog itself: catalog children without a
        // specific key are not catalog.
        _ => {
            if parent_role == role::CATALOG {
                0
            } else {
                parent_role
            }
        }
    }
}

fn collect_refs(value: &Object<'_>, r: u32, work: &mut Vec<(u32, u32)>) {
    match value {
        Object::Ref(num, _) if r != 0 => {
            work.push((*num, r));
        }
        Object::Array(items) => {
            for it in items {
                collect_refs(it, r, work);
            }
        }
        Object::Dict(entries) => {
            // Inline dict (e.g. /Names << /EmbeddedFiles ... >>,
            // resources font dict): refs inside keep the role of
            // the key that led here, refined by inner keys.
            for (k, v) in entries {
                let inner = child_role_for(r, k.as_slice(), value);
                collect_refs(v, if inner == 0 { r } else { inner }, work);
            }
        }
        _ => {}
    }
}

fn keys_changed(a: &Object<'_>, b: &Object<'_>) -> Vec<Vec<u8>> {
    let (Some(da), Some(db)) = (a.as_dict(), b.as_dict()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (k, va) in da {
        match db.iter().find(|(kb, _)| kb == k) {
            Some((_, vb)) if vb == va => {}
            _ => out.push(k.clone()),
        }
    }
    for (k, _) in db {
        if !da.iter().any(|(ka, _)| ka == k) {
            out.push(k.clone());
        }
    }
    out
}

/// Classified diff between two snapshots.
pub fn diff_snapshots(
    a: &BTreeMap<u32, IndirectObject<'_>>,
    b: &BTreeMap<u32, IndirectObject<'_>>,
    roles_a: &BTreeMap<u32, u32>,
    roles_b: &BTreeMap<u32, u32>,
) -> Vec<Change> {
    let mut out = Vec::new();
    let mut nums: Vec<u32> = a.keys().chain(b.keys()).copied().collect();
    nums.sort_unstable();
    nums.dedup();
    for num in nums {
        let roles =
            roles_a.get(&num).copied().unwrap_or(0) | roles_b.get(&num).copied().unwrap_or(0);
        let mut class = Class::from_roles(roles);
        let obj_type = b
            .get(&num)
            .or_else(|| a.get(&num))
            .and_then(|o| o.object.type_name().map(|t| t.to_vec()));
        if matches!(obj_type.as_deref(), Some(b"ObjStm") | Some(b"XRef")) {
            class = Class::Container;
        }
        match (a.get(&num), b.get(&num)) {
            (None, Some(_)) => out.push(Change {
                num,
                kind: ChangeKind::Added,
                class,
                roles,
                keys_changed: Vec::new(),
            }),
            (Some(_), None) => out.push(Change {
                num,
                kind: ChangeKind::Removed,
                class,
                roles,
                keys_changed: Vec::new(),
            }),
            (Some(x), Some(y)) => {
                if x.value_hash != y.value_hash {
                    out.push(Change {
                        num,
                        kind: ChangeKind::Modified,
                        class,
                        roles,
                        keys_changed: keys_changed(&x.object, &y.object),
                    });
                } else if x.gen != y.gen {
                    out.push(Change {
                        num,
                        kind: ChangeKind::GenerationBump,
                        class,
                        roles,
                        keys_changed: Vec::new(),
                    });
                } else if !same_source(x.source, y.source) {
                    out.push(Change {
                        num,
                        kind: ChangeKind::Repacked,
                        class,
                        roles,
                        keys_changed: Vec::new(),
                    });
                }
            }
            (None, None) => unreachable!(),
        }
    }
    out
}

fn same_source(a: ObjectSource, b: ObjectSource) -> bool {
    matches!(
        (a, b),
        (ObjectSource::Plain { .. }, ObjectSource::Plain { .. })
            | (
                ObjectSource::Compressed { .. },
                ObjectSource::Compressed { .. }
            )
    )
}

/// Full document analysis: per-transition diffs, shadowed
/// definitions, trailer changes, signature objects.
pub fn analyze(doc: &Document<'_>) -> Report {
    let root = doc.root_ref().unwrap_or((0, 0));
    let roles_per_snapshot: Vec<BTreeMap<u32, u32>> = doc
        .snapshots
        .iter()
        .map(|s| assign_roles(s, root))
        .collect();
    let mut transitions = Vec::new();
    let mut shadowed = Vec::new();
    for i in 0..doc.snapshots.len().saturating_sub(1) {
        let diff = diff_snapshots(
            &doc.snapshots[i],
            &doc.snapshots[i + 1],
            &roles_per_snapshot[i],
            &roles_per_snapshot[i + 1],
        );
        for c in &diff {
            if c.kind == ChangeKind::Modified {
                shadowed.push((c.num, i + 1));
            }
        }
        transitions.push(diff);
    }
    let mut trailer_changes = Vec::new();
    for i in 0..doc.revisions.len().saturating_sub(1) {
        let mut changed = Vec::new();
        for key in [&b"Root"[..], b"Info", b"ID"] {
            if doc.revisions[i].trailer_get(key) != doc.revisions[i + 1].trailer_get(key) {
                changed.push(key);
            }
        }
        trailer_changes.push(changed);
    }
    let signature_objects = doc
        .latest()
        .values()
        .filter(|o| is_sig_dict(&o.object))
        .map(|o| o.num)
        .collect();
    Report {
        transitions,
        shadowed_definitions: shadowed,
        unaccounted: doc.unaccounted.clone(),
        trailer_changes,
        signature_objects,
    }
}

/// First revision index in which a signature dictionary exists,
/// if any. The signed revision for policy purposes is the last
/// revision whose bytes the ByteRange covers; callers that know
/// it from `pdfsign` should pass it explicitly to
/// [`verify_post_signature`].
pub fn first_signature_revision(doc: &Document<'_>) -> Option<usize> {
    doc.snapshots
        .iter()
        .position(|s| s.values().any(|o| is_sig_dict(&o.object)))
}

/// Apply a post-signature policy: every change in transitions
/// after `signed_revision` must be allowed. Returns the denied
/// changes (empty = allowed). Unaccounted bytes always deny.
pub fn verify_post_signature(
    doc: &Document<'_>,
    signed_revision: usize,
    policy: Policy,
) -> Result<Report, Vec<Change>> {
    let report = analyze(doc);
    let mut denied: Vec<Change> = Vec::new();
    for (i, transition) in report.transitions.iter().enumerate() {
        if i < signed_revision {
            continue;
        }
        for change in transition {
            if !change_allowed(change, policy) {
                denied.push(change.clone());
            }
        }
        if !report.trailer_changes[i].is_empty() {
            denied.push(Change {
                num: 0,
                kind: ChangeKind::Modified,
                class: Class::Catalog,
                roles: role::CATALOG,
                keys_changed: report.trailer_changes[i]
                    .iter()
                    .map(|k| k.to_vec())
                    .collect(),
            });
        }
    }
    if !report.unaccounted.is_empty() {
        denied.push(Change {
            num: 0,
            kind: ChangeKind::Added,
            class: Class::Unknown,
            roles: 0,
            keys_changed: Vec::new(),
        });
    }
    if denied.is_empty() {
        Ok(report)
    } else {
        Err(denied)
    }
}

fn change_allowed(change: &Change, policy: Policy) -> bool {
    match policy {
        Policy::Strict => change.kind == ChangeKind::Repacked || change.class == Class::Container,
        Policy::AllowDss => {
            if change.kind == ChangeKind::Repacked || change.class == Class::Container {
                return true;
            }
            if change.class == Class::Dss {
                return true;
            }
            // Catalog change touching only /DSS.
            if change.class == Class::Catalog
                && change.kind == ChangeKind::Modified
                && change.keys_changed.len() == 1
                && change.keys_changed[0] == b"DSS"
            {
                return true;
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdfxref::tests::{assemble, stream_obj};
    use crate::pdfxref::{parse_document, DEFAULT_LIMITS};
    use alloc::format;

    fn base_pdf() -> Vec<u8> {
        assemble(
            &[
                (1, b"<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[6 0 R]/SigFlags 3>> >>".to_vec()),
                (2, b"<</Type/Pages/Kids[3 0 R]/Count 1>>".to_vec()),
                (3, b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Annots[5 0 R]>>".to_vec()),
                (4, stream_obj("", b"BT (signed text) Tj ET")),
                (5, b"<</Type/Annot/Subtype/Widget/Rect[0 0 100 20]/FT/Sig/T(sig)/V 7 0 R>>".to_vec()),
                (6, b"<</FT/Sig/T(sig)/V 7 0 R/Kids[5 0 R]>>".to_vec()),
                (7, b"<</Type/Sig/Filter/Adobe.PPKLite/ByteRange[0 10 20 30]/Contents<0011>>>".to_vec()),
            ],
            1,
        )
    }

    /// Append an incremental revision: new/changed objects plus
    /// xref table with /Prev to the previous section.
    fn append_revision(base: &[u8], objs: &[(u32, Vec<u8>)], root: u32) -> Vec<u8> {
        // Previous startxref value.
        let sx = base.windows(10).rposition(|w| w == b"startxref\n").unwrap() + 10;
        let prev: usize = core::str::from_utf8(
            &base[sx..base[sx..].iter().position(|b| !b.is_ascii_digit()).unwrap() + sx],
        )
        .unwrap()
        .parse()
        .unwrap();
        let mut pdf = base.to_vec();
        let mut offsets: Vec<(u32, usize)> = Vec::new();
        for (num, body) in objs {
            offsets.push((*num, pdf.len()));
            pdf.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
            pdf.extend_from_slice(body);
            pdf.extend_from_slice(b"\nendobj\n");
        }
        offsets.sort();
        let xref_pos = pdf.len();
        pdf.extend_from_slice(b"xref\n");
        // Contiguous groups.
        let mut i = 0;
        while i < offsets.len() {
            let start = offsets[i].0;
            let mut j = i;
            while j + 1 < offsets.len() && offsets[j + 1].0 == offsets[j].0 + 1 {
                j += 1;
            }
            pdf.extend_from_slice(format!("{start} {}\n", j - i + 1).as_bytes());
            for (_, off) in &offsets[i..=j] {
                pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            }
            i = j + 1;
        }
        let size = 16;
        pdf.extend_from_slice(
            format!(
                "trailer\n<</Size {size}/Root {root} 0 R/Prev {prev}>>\nstartxref\n{xref_pos}\n%%EOF\n"
            )
            .as_bytes(),
        );
        pdf
    }

    #[test]
    fn hide_attack_page_content_replaced() {
        let pdf = append_revision(
            &base_pdf(),
            &[(4, stream_obj("", b"BT (EVIL text) Tj ET"))],
            1,
        );
        let doc = parse_document(&pdf, DEFAULT_LIMITS).unwrap();
        assert_eq!(doc.revisions.len(), 2);
        let report = analyze(&doc);
        assert_eq!(report.signature_objects, alloc::vec![7]);
        let denied = verify_post_signature(&doc, 0, Policy::AllowDss).unwrap_err();
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].class, Class::PageContent);
        assert_eq!(denied[0].kind, ChangeKind::Modified);
        assert_eq!(report.shadowed_definitions, alloc::vec![(4, 1)]);
    }

    #[test]
    fn annotation_overlay_added_denied() {
        // New annotation object + page Annots updated.
        let pdf = append_revision(
            &base_pdf(),
            &[
                (3, b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Annots[5 0 R 8 0 R]>>".to_vec()),
                (8, b"<</Type/Annot/Subtype/FreeText/Rect[0 700 612 792]/Contents(evil)>>".to_vec()),
            ],
            1,
        );
        let doc = parse_document(&pdf, DEFAULT_LIMITS).unwrap();
        let denied = verify_post_signature(&doc, 0, Policy::AllowDss).unwrap_err();
        assert!(denied
            .iter()
            .any(|c| c.class == Class::Annotation && c.kind == ChangeKind::Added));
        assert!(denied.iter().any(|c| c.class == Class::Page));
    }

    #[test]
    fn dss_only_update_allowed_under_allow_dss() {
        let pdf = append_revision(
            &base_pdf(),
            &[
                (1, b"<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[6 0 R]/SigFlags 3>>/DSS 8 0 R>>".to_vec()),
                (8, b"<</Type/DSS/Certs[9 0 R]/OCSPs[]/CRLs[]>>".to_vec()),
                (9, stream_obj("", b"fake-cert-bytes")),
            ],
            1,
        );
        let doc = parse_document(&pdf, DEFAULT_LIMITS).unwrap();
        assert!(verify_post_signature(&doc, 0, Policy::AllowDss).is_ok());
        assert!(verify_post_signature(&doc, 0, Policy::Strict).is_err());
    }

    #[test]
    fn javascript_and_sigdict_changes_classified() {
        let pdf = append_revision(
            &base_pdf(),
            &[
                (1, b"<</Type/Catalog/Pages 2 0 R/Names<</JavaScript<</Names[(x) 8 0 R]>> >>/AcroForm<</Fields[6 0 R]/SigFlags 3>> >>".to_vec()),
                (8, b"<</S/JavaScript/JS(app.alert\\(1\\))>>".to_vec()),
            ],
            1,
        );
        let doc = parse_document(&pdf, DEFAULT_LIMITS).unwrap();
        let denied = verify_post_signature(&doc, 0, Policy::AllowDss).unwrap_err();
        assert!(
            denied.iter().any(|c| c.class == Class::JavaScript),
            "{denied:?}"
        );
        // Sig dict tamper.
        let pdf2 = append_revision(
            &base_pdf(),
            &[(
                7,
                b"<</Type/Sig/Filter/Adobe.PPKLite/ByteRange[0 10 20 30]/Contents<9999>>>".to_vec(),
            )],
            1,
        );
        let doc2 = parse_document(&pdf2, DEFAULT_LIMITS).unwrap();
        let denied2 = verify_post_signature(&doc2, 0, Policy::AllowDss).unwrap_err();
        assert_eq!(denied2[0].class, Class::SigDict);
    }

    #[test]
    fn no_change_revision_is_clean() {
        let base = base_pdf();
        let doc = parse_document(&base, DEFAULT_LIMITS).unwrap();
        assert_eq!(first_signature_revision(&doc), Some(0));
        assert!(verify_post_signature(&doc, 0, Policy::Strict).is_ok());
    }
}
