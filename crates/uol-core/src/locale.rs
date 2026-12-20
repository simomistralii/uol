//! `--locale en|fr|ar`: what a refusal means, in the reader's language.
//!
//! Every refusal keeps its code and its English detail, because the detail is
//! generated (names, values, positions) and a code is what a reader searches for.
//! A locale adds one line under it: what that family of refusals means and what
//! to do, written for each of the refusal groups in French and Arabic. The table
//! is checked by a test against docs/refusals.md, so a new group cannot appear
//! without its translation.

/// The locales this build speaks.
pub const LOCALES: &[&str] = &["en", "fr", "ar"];

/// (group, French, Arabic)
const GROUPS: &[(&str, &str, &str)] = &[
    ("ADDR", "Adresse refusée : son checksum, son réseau ou son type ne correspond pas à la chaîne. Vérifiez l'adresse avant de signer.",
     "عنوان مرفوض: المجموع الاختباري أو الشبكة أو النوع لا يطابق السلسلة. تحقّق من العنوان قبل التوقيع."),
    ("AGENT", "Agent refusé : budget dépassé, mode trop élevé, agent imbriqué ou appel incorrect.",
     "وكيل مرفوض: تجاوز الميزانية أو وضع أعلى من البرنامج أو وكيل متداخل أو استدعاء غير صحيح."),
    ("AIRGAP", "Mode air-gap : aucun appel réseau n'est permis dans cette exécution.",
     "وضع العزل: لا يُسمح بأي اتصال بالشبكة في هذا التشغيل."),
    ("ARITY", "Mauvais nombre d'arguments pour cette fonction.",
     "عدد الوسائط غير صحيح لهذه الدالة."),
    ("BIND", "Appel depuis un autre langage refusé : valeur ou fonction non représentable.",
     "استدعاء من لغة أخرى مرفوض: قيمة أو دالة لا يمكن تمثيلها."),
    ("CAP", "Capacité déclarée hors du mode du programme.",
     "صلاحية مُعلنة خارج وضع البرنامج."),
    ("CFG", "Fichier de configuration des nœuds invalide.",
     "ملف إعداد العُقد غير صالح."),
    ("CHAIN", "Chaîne refusée : famille sans réseau, identité non vérifiable ou écriture non prouvée.",
     "سلسلة مرفوضة: عائلة بلا شبكة أو هوية لا يمكن التحقق منها أو كتابة غير مُثبتة."),
    ("CODEGEN", "Cette cible de compilation ne sait pas exprimer ce programme ; rien n'est généré.",
     "هدف الترجمة هذا لا يستطيع التعبير عن هذا البرنامج؛ لم يُولَّد شيء."),
    ("ENTROPY", "Source d'entropie absente ou non déclarée pour générer une clé.",
     "مصدر العشوائية غائب أو غير مُعلن لتوليد مفتاح."),
    ("FEE", "Frais refusés : trop bas pour être relayés, ou anormalement élevés. Indiquez le plafond si c'est voulu.",
     "رسوم مرفوضة: أقل من حد النقل أو مرتفعة بشكل غير طبيعي. حدّد السقف إن كان ذلك مقصودًا."),
    ("FMT", "Le formateur refuse d'écrire : il changerait le programme ou perdrait un commentaire.",
     "المُنسِّق يرفض الكتابة: سيغيّر البرنامج أو يفقد تعليقًا."),
    ("HIST", "Historique indisponible : index local absent, ou lié à une autre chaîne.",
     "السجل غير متاح: الفهرس المحلي غائب أو مرتبط بسلسلة أخرى."),
    ("KEY", "Clé matérielle : l'adaptateur n'existe pas, et une KeyHandle ne s'exporte jamais.",
     "مفتاح عتادي: المحوّل غير موجود، ومقبض المفتاح لا يُصدَّر أبدًا."),
    ("LEX", "Erreur de lecture du source : chaîne ou commentaire non terminé, caractère inattendu.",
     "خطأ في قراءة المصدر: نص أو تعليق غير مُغلق أو حرف غير متوقع."),
    ("LOOP", "Boucle refusée : l'invariant ne tient pas, ou le variant ne décroît pas.",
     "حلقة مرفوضة: الثابت لا يتحقق أو المتناقص لا يتناقص."),
    ("MODE", "Mode d'exécution absent, inconnu ou ne permettant pas cette primitive (read, sign, audit).",
     "وضع التنفيذ غائب أو مجهول أو لا يسمح بهذه العملية (قراءة، توقيع، تدقيق)."),
    ("NAME", "Nom inconnu, déjà déclaré, ou réservé comme mot-clé dans une des langues.",
     "اسم مجهول أو مُعلن مسبقًا أو محجوز ككلمة مفتاحية في إحدى اللغات."),
    ("NET", "Réseau du nœud absent, inconnu ou différent de celui de la chaîne.",
     "شبكة العقدة غائبة أو مجهولة أو مختلفة عن شبكة السلسلة."),
    ("NODE", "Nœud non déclaré, sans chaîne, ou argument qui n'est pas un nœud.",
     "عقدة غير مُعلنة أو بلا سلسلة أو وسيط ليس عقدة."),
    ("PARSE", "Erreur de syntaxe : le programme ne suit pas la grammaire.",
     "خطأ نحوي: البرنامج لا يتبع القواعد."),
    ("PKG", "Paquet refusé : signature absente ou non fiable, contenu modifié ou version flottante.",
     "حزمة مرفوضة: توقيع غائب أو غير موثوق، أو محتوى معدَّل، أو إصدار غير ثابت."),
    ("PSBT", "PSBT refusée : illisible, montant non prouvé ou contradictoire, aucune entrée à cette clé, ou type de signature autre que SIGHASH_ALL.",
     "PSBT مرفوضة: غير مقروءة، أو مبلغ غير مثبت أو متناقض، أو لا مدخل لهذا المفتاح، أو نوع توقيع غير SIGHASH_ALL."),
    ("PROOF", "Preuve PCC refusée : construction hors du fragment certifiable, ou certificat absent ou périmé.",
     "برهان مرفوض: بنية خارج الجزء القابل للإثبات، أو شهادة غائبة أو قديمة."),
    ("REORG", "Réorganisation : la chaîne de Solana ne se réorganise pas après la racine, ou l'argument n'est pas un relevé fait par sommet(nœud).",
     "إعادة تنظيم: سلسلة سولانا لا يُعاد تنظيمها بعد الجذر، أو الوسيط ليس سجلاً من قمة(عقدة)."),
    ("RPC", "Appel de nœud refusé : point d'accès injoignable, méthode non autorisée ou réponse invalide.",
     "استدعاء عقدة مرفوض: نقطة اتصال غير متاحة أو طريقة غير مسموحة أو رد غير صالح."),
    ("RUN", "Erreur à l'exécution : assertion fausse, division par zéro, index hors limites ou conversion impossible.",
     "خطأ أثناء التنفيذ: تأكيد خاطئ أو قسمة على صفر أو فهرس خارج الحدود أو تحويل مستحيل."),
    ("SPV", "Preuve SPV refusée : arbre de Merkle incohérent, preuve de travail insuffisante, en-têtes non chaînés, ou transaction absente de la preuve.",
     "إثبات SPV مرفوض: شجرة ميركل غير متسقة، أو إثبات عمل غير كافٍ، أو رؤوس غير متسلسلة، أو معاملة غائبة عن الإثبات."),
    ("SCAM", "Destinataire suspect : l'adresse ressemble à une adresse connue sans être elle (empoisonnement d'adresse). Comparez-la en entier.",
     "مستلم مشبوه: العنوان يشبه عنواناً معروفاً دون أن يكونه (تسميم العناوين). قارنه كاملاً."),
    ("SEC", "Règle de sécurité : point d'accès tiers, transaction non signée localement, ou clé hors d'un bloc secure.",
     "قاعدة أمان: نقطة اتصال خارجية، أو معاملة غير موقّعة محليًا، أو مفتاح خارج كتلة آمنة."),
    ("SECRET", "Une valeur @secret ne peut décider d'une branche ni servir d'index, et doit être annotée.",
     "القيمة السرية لا تقرّر فرعًا ولا تُستخدم فهرسًا، ويجب وسمها بـ @secret."),
    ("SIM", "La simulation du nœud échoue : la transaction serait rejetée ; rien n'a été envoyé.",
     "فشلت محاكاة العقدة: كانت المعاملة ستُرفض؛ لم يُرسَل شيء."),
    ("TYPE", "Type inconnu, ou prévu par la spécification mais pas encore implémenté.",
     "نوع مجهول، أو منصوص عليه في المواصفة لكنه غير مُنفَّذ بعد."),
];

/// The refusal groups that have a translation, for the test that keeps the
/// table complete.
pub fn groups() -> Vec<&'static str> {
    GROUPS.iter().map(|g| g.0).collect()
}

/// The first `UOL-GROUP-NNN` code in a message, if any.
pub fn code_in(text: &str) -> Option<&str> {
    let start = text.find("UOL-")?;
    let rest = &text[start..];
    let end = rest
        .char_indices()
        .find(|(i, c)| *i > 4 && !(c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '-'))
        .map(|(i, _)| i)
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// What a refusal means in `locale`, or None for English or an unknown code.
pub fn explain(code: &str, locale: &str) -> Option<&'static str> {
    let group = code.strip_prefix("UOL-")?.split('-').next()?;
    let row = GROUPS.iter().find(|g| g.0 == group)?;
    match locale {
        "fr" => Some(row.1),
        "ar" => Some(row.2),
        _ => None,
    }
}

/// The line a locale adds under a refusal: the label of the locale and the
/// explanation, or nothing.
pub fn annotate(message: &str, locale: &str) -> Option<String> {
    let code = code_in(message)?;
    let text = explain(code, locale)?;
    let label = match locale {
        "fr" => "en français",
        _ => "بالعربية",
    };
    Some(format!("  {} ({}): {}", label, code, text))
}
