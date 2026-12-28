//! The keyword table: every surface form in every supported language maps to one
//! canonical token. This is what makes EN/FR/AR one language rather than three
//! dialects with a translator in front.

use std::collections::HashMap;
use std::sync::OnceLock;

/// (canonical, surface forms). A program may mix forms freely: the table is
/// global, not per-file, so code-switching needs no marker.
const TABLE: &[(&str, &[&str])] = &[
    ("LET", &["let", "soit", "var", "ليكن", "دع"]),
    ("IF", &["if", "si", "إذا", "اذا"]),
    ("THEN", &["then", "alors", "فإن", "فان"]),
    ("ELSE", &["else", "sinon", "وإلا", "والا"]),
    ("END", &["end", "fin", "نهاية", "انتهى"]),
    ("WHILE", &["while", "tantque", "طالما"]),
    ("DO", &["do", "faire", "افعل"]),
    ("FOR", &["for", "pour", "لكل"]),
    ("IN", &["in", "dans", "في"]),
    ("FN", &["fn", "fonction", "func", "دالة"]),
    ("RETURN", &["return", "retourner", "أرجع", "ارجع"]),
    ("PRINT", &["print", "afficher", "اطبع"]),
    ("AND", &["and", "et", "و"]),
    ("OR", &["or", "ou", "أو", "او"]),
    ("NOT", &["not", "non", "ليس"]),
    ("TRUE", &["true", "vrai", "صحيح"]),
    ("FALSE", &["false", "faux", "خطأ", "خطا"]),
    ("NODE", &["node", "nœud", "noeud", "عقدة"]),
    ("MODEL", &["model", "modèle", "modele", "نموذج"]),
    ("RPC", &["rpc"]),
    ("ALLOW", &["allow", "autoriser", "السماح"]),
    ("FALLBACK", &["fallback", "secours", "احتياطي"]),
    ("CHAIN", &["chain", "chaine", "chaîne", "سلسلة"]),
    ("NETWORK", &["network", "reseau", "réseau", "شبكة"]),
    ("SECURE", &["secure", "securise", "sécurisé", "آمن"]),
    ("TRY", &["try", "essayer", "حاول"]),
    ("CATCH", &["catch", "attraper", "التقط"]),
    ("BREAK", &["break", "interrompre", "توقف"]),
    ("CONTINUE", &["continue", "continuer", "تابع"]),
    ("ASSERT", &["assert", "verifier", "vérifier", "تحقق"]),
    ("MODE", &["mode", "نمط", "وضع"]),
    ("ENTROPY", &["entropy", "entropie", "entropía", "عشوائية"]),
    ("AGENT", &["agent", "موكل", "وكيل"]),
    ("INVARIANT", &["invariant", "ثابت", "باقٍ"]),
    ("VARIANT", &["variant", "متناقص", "متغيّر"]),
    ("SPAWN", &["spawn", "lance", "أطلق"]),
    ("BUDGET", &["budget", "plafond", "ميزانية"]),
];

/// Builtin functions are localized too, so `solde(adresse)` and
/// `balance(address)` reach the same canonical call.
const BUILTINS: &[(&str, &[&str])] = &[
    ("BALANCE", &["balance", "solde", "رصيد"]),
    ("DERIVE", &["derive", "dériver", "deriver", "اشتق"]),
    ("SIGN", &["sign", "signer", "وقّع", "وقع"]),
    ("BROADCAST", &["broadcast", "diffuser", "بثّ", "بث"]),
    ("WATCH", &["watch", "surveiller", "راقب"]),
    ("RAW_RPC", &["raw_rpc", "rpc_brut", "استدعاء_خام"]),
    ("QUORUM", &["quorum", "إجماع"]),
    ("HISTORY", &["history", "historique", "سجل"]),
    ("PSBT", &["psbt", "معاملة_جزئية"]),
    ("TIP", &["tip", "sommet", "قمة"]),
    ("REORG", &["reorg", "réorganisation", "reorganisation", "إعادة_تنظيم"]),
    ("HEALTH", &["health", "santé", "sante", "صحة"]),
    ("LOOKALIKE", &["lookalike", "ressemblante", "مشابه"]),
    ("INSPECT", &["inspect", "inspecter", "افحص"]),
    ("WAIT_TX", &["wait_tx", "attendre_tx", "انتظر_المعاملة"]),
    ("INCLUSION", &["inclusion", "إثبات_إدراج"]),
    ("ACCOUNT_PROOF", &["account_proof", "preuve_compte", "إثبات_حساب"]),
    ("LIGHT_CLIENT", &["light_client", "client_léger", "client_leger", "العميل_الخفيف"]),
    ("READ_CONTRACT", &["read_contract", "lire_contrat", "اقرأ_العقد"]),
    ("EVENTS", &["events", "événements", "evenements", "أحداث"]),
    ("CALLDATA", &["calldata", "données_appel", "donnees_appel", "بيانات_الاستدعاء"]),
    ("MUSIG_KEY", &["musig_key", "clé_musig", "cle_musig", "مفتاح_مشترك"]),
    ("SIGNATURES", &["signatures", "تواقيع"]),
    ("PATCH", &["patch", "correctif", "رقعة"]),
    ("EXPOSURE", &["exposure", "exposition", "انكشاف"]),
    ("REMEMBER", &["remember", "mémoriser", "memoriser", "احفظ"]),
    ("RECALL", &["recall", "rappeler", "استرجع"]),
    ("PLAN", &["plan", "planifier", "خطط"]),
    ("ACT", &["act", "agir", "نفّذ", "نفذ"]),
    ("SEND", &["send", "envoyer", "أرسل", "ارسل"]),
    ("RECEIVE", &["receive", "recevoir", "استقبل"]),
    ("SCHEDULE", &["schedule", "ordonnancer", "جدول"]),
    ("SHAMIR_SPLIT", &["shamir_split", "partager_phrase", "قسّم_العبارة", "قسم_العبارة"]),
    ("GUARDIANS", &["guardians", "gardiens", "أوصياء"]),
    ("SHAMIR_COMBINE", &["shamir_combine", "réunir_parts", "reunir_parts", "اجمع_الأجزاء"]),
    ("TOKENS", &["tokens", "jetons", "رموز"]),
    ("ASK", &["ask", "demander", "اسأل"]),
    ("APPROVALS", &["approvals", "autorisations", "أذونات"]),
    ("CHECKUP", &["checkup", "bilan", "فحص_أمني"]),
    ("SIGN_REQUEST", &["sign_request", "demande_signature", "طلب_توقيع"]),
    ("ATTACH_SIGNATURE", &["attach_signature", "joindre_signature", "أرفق_التوقيع"]),
    ("STREAM", &["stream", "flux", "تدفق"]),
    ("ROTATE", &["rotate", "changer_clé", "changer_cle", "بدّل_المفتاح", "بدل_المفتاح"]),
    ("VERIFY_ROTATION", &["verify_rotation", "vérifier_rotation", "verifier_rotation", "تحقق_من_التبديل"]),
    ("ZK_VERIFY", &["zk_verify", "vérifier_zk", "verifier_zk", "تحقق_من_الإثبات_الصفري"]),
    ("KZG_VERIFY", &["kzg_verify", "vérifier_kzg", "verifier_kzg", "تحقق_من_إثبات_الالتزام"]),
    ("PQ_KEY", &["pq_key", "clé_pq", "cle_pq", "مفتاح_ما_بعد_الكم"]),
    ("PQ_SEAL", &["pq_seal", "sceller_pq", "اختم_ما_بعد_الكم"]),
    ("PQ_OPEN", &["pq_open", "ouvrir_pq", "افتح_ما_بعد_الكم"]),
    ("AUDIT", &["audit", "auditer", "دقّق", "دقق"]),
    ("MNEMONIC", &["mnemonic", "mnémonique", "mnemonique", "عبارة"]),
    ("ADDRESS", &["address", "adresse", "عنوان"]),
    ("LEN", &["len", "longueur", "طول"]),
    ("STR", &["str", "texte", "نص"]),
    ("INT", &["int", "entier", "عدد"]),
    ("RANGE", &["range", "intervalle", "مدى"]),
    ("KEYS", &["keys", "cles", "clés", "مفاتيح"]),
    ("TYPE", &["type", "نوع"]),
    ("KEY_HANDLE", &["key_handle", "porte_cle", "مقبض_مفتاح"]),
    ("SOFTWARE_EXPORT", &["software_export", "export_logiciel", "تصدير_برمجي"]),
];

/// Dotted constructors (specification issue #6): `Node.rpc(url)`,
/// `EntropySource.hardware()`, `Wallet.from_mnemonic(phrase, chain)` and
/// `KeyHandle.software_export(handle)` are sugar. The parser rewrites each into
/// the canonical form (`node n = rpc(url)`, `entropy hardware`,
/// `derive(phrase, chain)`, `software_export(handle)`), so the AST, and every
/// pass after it, cannot tell the two spellings apart, and `uol fmt` prints the
/// canonical one. Type names are English in every language (`Int`, `Address`);
/// a dotted type also takes its own French and Arabic names, and `Node` every
/// spelling of the `node` keyword (`nœud`, `عقدة`), which the lexer reads as
/// that keyword.
const DOTTED_TYPES: &[(&str, &[&str])] = &[
    ("NODE", &["Node", "Nœud", "Noeud"]),
    ("ENTROPY_SOURCE", &["EntropySource", "SourceEntropie", "مصدر_العشوائية"]),
    ("WALLET", &["Wallet", "Portefeuille", "محفظة"]),
    ("KEY_HANDLE", &["KeyHandle", "PorteClé", "PorteCle", "مقبض_مفتاح"]),
];

/// The methods of a dotted type that have their own surface forms. `Node.rpc`
/// is the `rpc` keyword, `rpc` in every language; an entropy source's method is
/// its kind (`hardware`, `seed_file`, `deterministic`), written in English in
/// every language as `entropy hardware` is; `KeyHandle.software_export` takes
/// every spelling of the `software_export` builtin.
const DOTTED_METHODS: &[(&str, &str, &[&str])] = &[(
    "WALLET",
    "FROM_MNEMONIC",
    &["from_mnemonic", "depuis_mnémonique", "depuis_mnemonique", "من_عبارة"],
)];

/// The canonical dotted type a word names (`Portefeuille` -> `WALLET`), if any.
/// The `node` keyword's spellings are not words here: the lexer makes them the
/// keyword `NODE`, and the parser takes that keyword as the type `Node`.
pub fn dotted_type(word: &str) -> Option<&'static str> {
    DOTTED_TYPES.iter().find(|(_, forms)| forms.contains(&word)).map(|(c, _)| *c)
}

/// The canonical method a word names on a dotted type, for the methods that
/// have surface forms of their own.
pub fn dotted_method(ty: &str, word: &str) -> Option<&'static str> {
    DOTTED_METHODS
        .iter()
        .find(|(t, _, forms)| *t == ty && forms.contains(&word))
        .map(|(_, m, _)| *m)
}

/// Every dotted type and its surface forms, for docs, tests and `uol keywords`.
pub fn dotted_type_table() -> Vec<(&'static str, Vec<&'static str>)> {
    DOTTED_TYPES.iter().map(|(c, f)| (*c, f.to_vec())).collect()
}

pub fn dotted_method_table() -> Vec<(&'static str, &'static str, Vec<&'static str>)> {
    DOTTED_METHODS.iter().map(|(t, m, f)| (*t, *m, f.to_vec())).collect()
}

fn index() -> &'static (HashMap<&'static str, &'static str>, HashMap<&'static str, &'static str>) {
    static IDX: OnceLock<(HashMap<&'static str, &'static str>, HashMap<&'static str, &'static str>)> =
        OnceLock::new();
    IDX.get_or_init(|| {
        let mut kw = HashMap::new();
        for (canon, forms) in TABLE {
            for f in *forms {
                kw.insert(*f, *canon);
            }
        }
        let mut bi = HashMap::new();
        for (canon, forms) in BUILTINS {
            for f in *forms {
                bi.insert(*f, *canon);
            }
        }
        (kw, bi)
    })
}

pub fn canonical_keyword(word: &str) -> Option<&'static str> {
    index().0.get(word).copied()
}

pub fn canonical_builtin(word: &str) -> Option<&'static str> {
    index().1.get(word).copied()
}

/// Every surface form, for docs and for the `uol keywords` listing.
pub fn keyword_table() -> Vec<(&'static str, Vec<&'static str>)> {
    TABLE.iter().map(|(c, f)| (*c, f.to_vec())).collect()
}

pub fn builtin_table() -> Vec<(&'static str, Vec<&'static str>)> {
    BUILTINS.iter().map(|(c, f)| (*c, f.to_vec())).collect()
}
