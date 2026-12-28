//! `--locale en|fr|ar`: what a refusal means, in the reader's language.
//!
//! Every refusal keeps its code and its English detail, because the detail is
//! generated (names, values, positions) and a code is what a reader searches for.
//! A locale adds one line under it: what that family of refusals means and what
//! to do, in French and Arabic: for each code of the groups that stand between a
//! user and their money, and for every other code by its group. Tests check
//! both tables against docs/refusals.md, so a new code in those groups, or a
//! new group, cannot appear without its translation.

/// Refusal groups whose every code has its own explanation: the ones that stand
/// between a user and their money (addresses, fees, simulation, look-alikes,
/// modes, secrets, keys, PSBT, SPV, reorgs). A test holds them complete.
pub const PER_CODE_GROUPS: &[&str] = &["ADDR", "FEE", "SIM", "SCAM", "SEC", "MODE", "KEY", "PSBT", "SPV", "REORG", "MUSIG", "SHARE", "FROST", "SPEND"];

/// One explanation per code, in French and Arabic. A code here wins over its
/// group's line.
const CODES: &[(&str, &str, &str)] = &[
    ("UOL-ADDR-001", "Adresse illisible : la somme de contrôle, la casse ou un caractère est faux. Recopiez-la depuis la source.",
     "عنوان غير مقروء: المجموع الاختباري أو حالة الأحرف أو حرف ما خاطئ. انسخه من مصدره من جديد."),
    ("UOL-ADDR-002", "Adresse d'un autre réseau (par exemple testnet au lieu de regtest) : rien n'est envoyé à un réseau qui n'est pas le sien.",
     "عنوان لشبكة أخرى (مثلاً testnet بدل regtest): لا يُرسل شيء إلى شبكة ليست شبكته."),
    ("UOL-ADDR-003", "Adresse EVM sans somme de contrôle EIP-55 : un destinataire doit l'avoir. Utilisez la forme proposée dans le message.",
     "عنوان EVM بلا مجموع اختباري EIP-55: يجب أن يحمله المستلم. استعمل الصيغة المقترحة في الرسالة."),
    ("UOL-ADDR-004", "La somme de contrôle EIP-55 ne correspond pas : un caractère est faux quelque part. Ne devinez pas, recopiez l'adresse.",
     "المجموع الاختباري EIP-55 لا يطابق: حرف ما خاطئ. لا تخمّن، انسخ العنوان من جديد."),
    ("UOL-ADDR-005", "Version de témoin que rien ne sait dépenser aujourd'hui : des fonds envoyés là seraient bloqués.",
     "نسخة شاهد لا يستطيع أحد إنفاقها اليوم: الأموال المرسلة إليها ستُحتجز."),
    ("UOL-ADDR-006", "Transaction EVM sans destinataire : elle créerait un contrat. Ajoutez \"to\", ou \"create\": true si c'est voulu.",
     "معاملة EVM بلا مستلم: ستُنشئ عقداً. أضف \"to\"، أو \"create\": true إن كان ذلك مقصوداً."),
    ("UOL-FEE-001", "Frais trop bas : moins de 1 sat/vB, aucun nœud ne relaierait la transaction.",
     "رسوم منخفضة جداً: أقل من 1 ساتوشي/بايت افتراضي، لن تنقل أي عقدة المعاملة."),
    ("UOL-FEE-002", "Frais au-dessus du plafond : probablement une faute de frappe. Écrivez \"max_fee_rate\" si c'est voulu.",
     "رسوم فوق السقف: على الأرجح خطأ في الكتابة. اكتب \"max_fee_rate\" إن كان ذلك مقصوداً."),
    ("UOL-FEE-003", "Les frais ne sont pas inférieurs au montant envoyé. Écrivez \"allow_fee_above_amount\": true si c'est voulu.",
     "الرسوم ليست أقل من المبلغ المرسل. اكتب \"allow_fee_above_amount\": true إن كان ذلك مقصوداً."),
    ("UOL-FEE-004", "Frais EVM au-dessus du plafond de 0,1 unité native. Écrivez \"max_fee_total\" si c'est voulu.",
     "رسوم EVM فوق سقف 0.1 من العملة الأصلية. اكتب \"max_fee_total\" إن كان ذلك مقصوداً."),
    ("UOL-SIM-001", "Le nœud Bitcoin a rejeté la transaction en simulation (testmempoolaccept) : rien n'a été envoyé.",
     "رفضت عقدة بيتكوين المعاملة في المحاكاة (testmempoolaccept): لم يُرسل شيء."),
    ("UOL-SIM-002", "Le validateur Solana a rejeté la transaction en simulation : rien n'a été envoyé.",
     "رفض مدقق سولانا المعاملة في المحاكاة: لم يُرسل شيء."),
    ("UOL-SIM-003", "L'appel EVM échoue en simulation (eth_call ou estimateGas) : il échouerait aussi sur la chaîne, en coûtant des frais.",
     "يفشل استدعاء EVM في المحاكاة (eth_call أو estimateGas): سيفشل أيضاً على السلسلة ويكلّف رسوماً."),
    ("UOL-SIM-004", "La simulation compte trop d'appels pour être lue (plus de 2000) : la transaction n'est pas signée.",
     "المحاكاة فيها استدعاءات أكثر من أن تُقرأ (أكثر من 2000): لا تُوقَّع المعاملة."),
    ("UOL-SCAM-001", "Le destinataire ressemble à une adresse de votre carnet sans être elle : c'est la forme de l'empoisonnement d'adresse. Comparez-la en entier.",
     "المستلم يشبه عنواناً من دفترك دون أن يكونه: هذا شكل تسميم العناوين. قارنه كاملاً."),
    ("UOL-SCAM-002", "inspect lit du code de contrat EVM ; cette chaîne n'en a pas.",
     "inspect يقرأ شيفرة عقود EVM، وهذه السلسلة ليست منها."),
    ("UOL-SCAM-010", "Le nœud ne connaît pas une des transactions données : ses signatures ne peuvent pas être lues.",
     "العقدة لا تعرف إحدى المعاملات المعطاة: لا يمكن قراءة تواقيعها."),
    ("UOL-SCAM-011", "signatures lit des transactions EVM ; cette chaîne n'en a pas.",
     "signatures يقرأ معاملات EVM، وهذه السلسلة ليست منها."),
    ("UOL-SEC-001", "Identifiants écrits dans l'URL du nœud : ils finiraient dans les journaux. Passez-les par UOL_RPC_AUTH.",
     "بيانات الدخول مكتوبة في رابط العقدة: ستنتهي في السجلات. مرّرها عبر UOL_RPC_AUTH."),
    ("UOL-SEC-002", "broadcast n'envoie que ce que ce programme a signé localement : affectez le résultat de sign(...) à un nom, puis diffusez ce nom.",
     "broadcast لا يرسل إلا ما وقّعه هذا البرنامج محلياً: أسند نتيجة sign(...) إلى اسم ثم ابثّ ذلك الاسم."),
    ("UOL-SEC-003", "Cette opération touche une clé : elle doit être dans un bloc secure { ... }.",
     "هذه العملية تلمس مفتاحاً: يجب أن تكون داخل كتلة secure { ... }."),
    ("UOL-MODE-001", "Le programme ne déclare pas de mode : commencez par mode read, mode sign ou mode audit.",
     "البرنامج لا يعلن نمطاً: ابدأ بـ mode read أو mode sign أو mode audit."),
    ("UOL-MODE-002", "Mode inconnu : un programme est read, sign ou audit.",
     "نمط غير معروف: البرنامج إما read أو sign أو audit."),
    ("UOL-MODE-003", "Cette primitive n'est pas permise dans ce mode (par exemple diffuser en mode read, ou le réseau en mode audit).",
     "هذه الأداة غير مسموحة في هذا النمط (مثل البث في نمط read، أو الشبكة في نمط audit)."),
    ("UOL-MODE-004", "Cette méthode écrit, signe ou touche aux clés sur le nœud, et un programme read n'écrit jamais.",
     "هذه الطريقة تكتب أو توقّع أو تمسّ المفاتيح على العقدة، وبرنامج read لا يكتب أبدًا."),
    ("UOL-KEY-001", "Signer avec un KeyHandle demande l'adaptateur de l'appareil, que cette version n'a pas.",
     "التوقيع بـ KeyHandle يتطلب محوّل الجهاز، وهذه النسخة لا تملكه."),
    ("UOL-KEY-002", "Un KeyHandle ne s'exporte jamais vers le logiciel : c'est la raison d'être du type.",
     "لا يُصدَّر KeyHandle أبداً إلى البرمجيات: هذا سبب وجود هذا النوع."),
    ("UOL-KEY-010", "UOL_SIGNER désigne un signataire qui ne démarre pas : corrigez le chemin, ou reconstruisez avec cargo build.",
     "UOL_SIGNER يشير إلى موقّع لا يعمل: صحّح المسار أو أعد البناء بـ cargo build."),
    ("UOL-KEY-011", "Le signataire uol-signer a cessé de répondre : relancez la commande.",
     "توقف الموقّع uol-signer عن الرد: أعد تشغيل الأمر."),
    ("UOL-KEY-012", "uol-signer a refusé l'opération (clé ou entrée invalide) ; aucune donnée secrète n'est répétée dans le message.",
     "رفض uol-signer العملية (مفتاح أو مُدخل غير صالح)؛ لا تُكرَّر أي بيانات سرية في الرسالة."),
    ("UOL-KEY-013", "uol-signer a redémarré depuis que cette clé a été ouverte : sa graine est effacée. Dérivez le compte à nouveau.",
     "أُعيد تشغيل uol-signer منذ فتح هذا المفتاح، فمُحيت بذرته. اشتق الحساب من جديد."),
    ("UOL-KEY-014", "Cette clé privée reste dans uol-signer : elle n'a pas d'octets en Python et ne se sérialise pas.",
     "هذا المفتاح الخاص يبقى داخل uol-signer: لا بايتات له في Python ولا يُسلسَل."),
    ("UOL-KEY-015", "Une clé d'une courbe ne signe pas sur une autre (secp256k1 et ed25519 sont séparées).",
     "مفتاح منحنى لا يوقّع على منحنى آخر (secp256k1 وed25519 منفصلان)."),
    ("UOL-KEY-016", "Cette graine a été ouverte par uol, sans phrase de passe BIP-39 : seul le signataire dans uol la détient.",
     "هذه البذرة فتحها uol، بلا عبارة مرور BIP-39: لا يملكها إلا الموقّع داخل uol."),
    ("UOL-KEY-017", "La mémoire verrouillée est exigée (--require-locked-memory ou UOL_REQUIRE_MLOCK=1), et celle des graines et des parts n'a pas pu être verrouillée : rien n'est signé. Relevez la limite (ulimit -l).",
     "الذاكرة المقفلة مطلوبة (--require-locked-memory أو UOL_REQUIRE_MLOCK=1)، وتعذّر قفل ذاكرة البذور والحصص: لا يُوقَّع شيء. ارفع الحد (ulimit -l)."),
    ("UOL-PSBT-001", "PSBT illisible : ce n'est pas du base64, pas une PSBT, ou une PSBT version 2 que cette version ne lit pas encore.",
     "PSBT غير مقروءة: ليست base64، أو ليست PSBT، أو PSBT من النسخة 2 لا تقرؤها هذه النسخة بعد."),
    ("UOL-PSBT-002", "PSBT mal formée : une clé répétée, ou une transaction déjà signée à l'intérieur.",
     "PSBT غير سليمة: مفتاح مكرر، أو معاملة موقّعة بالفعل في داخلها."),
    ("UOL-PSBT-003", "Le montant d'une entrée est contredit par sa transaction précédente : c'est la forme d'une attaque sur les frais. Rien n'est signé.",
     "مبلغ أحد المدخلات تناقضه معاملته السابقة: هذا شكل هجوم على الرسوم. لم يُوقَّع شيء."),
    ("UOL-PSBT-004", "Une entrée ne dit pas quelle sortie elle dépense : son montant est inconnu, donc rien n'est signé.",
     "أحد المدخلات لا يذكر المخرج الذي ينفقه: مبلغه مجهول، فلا يُوقَّع شيء."),
    ("UOL-PSBT-005", "Aucune entrée de cette PSBT n'appartient à cette clé : vérifiez le chemin (\"path\") ou la phrase.",
     "لا ينتمي أي مدخل في هذه PSBT إلى هذا المفتاح: تحقق من المسار (\"path\") أو العبارة."),
    ("UOL-PSBT-006", "Type d'adresse non pris en charge pour l'instant : P2WPKH et Taproot seulement, sur Bitcoin.",
     "نوع عنوان غير مدعوم حالياً: P2WPKH وTaproot فقط، على بيتكوين."),
    ("UOL-PSBT-007", "Type de signature demandé non pris en charge : UOL signe SIGHASH_ALL (et SIGHASH_DEFAULT pour Taproot) seulement.",
     "نوع التوقيع المطلوب غير مدعوم: يوقّع UOL بـ SIGHASH_ALL فقط (وSIGHASH_DEFAULT لـ Taproot)."),
    ("UOL-PSBT-008", "Le champ \"psbt\" donné à sign doit être le texte base64 de la PSBT.",
     "الحقل \"psbt\" المعطى لـ sign يجب أن يكون نص PSBT بترميز base64."),
    ("UOL-FROST-001", "Un signataire FROST a fourni une part de signature ou des engagements invalides ; le message dit lequel. Rien n'est signé.",
     "قدّم أحد موقّعي FROST جزء توقيع أو التزامات غير صالحة؛ الرسالة تذكر أيّهم. لم يُوقَّع شيء."),
    ("UOL-FROST-002", "FROST refusé : seuil impossible, chaîne autre que Bitcoin testnet ou regtest, clé de groupe ou adresse qui ne correspondent pas.",
     "FROST مرفوض: عتبة مستحيلة، أو سلسلة غير بيتكوين testnet أو regtest، أو مفتاح مجموعة أو عنوان لا يتطابقان."),
    ("UOL-FROST-003", "Pas assez de signataires : il en faut au moins le seuil, chacun présent sur toutes les entrées.",
     "عدد الموقّعين غير كافٍ: يلزم على الأقل عدد العتبة، وكل واحد حاضر في كل المدخلات."),
    ("UOL-FROST-004", "Fichier de part FROST refusé : illisible, abîmé, d'une autre clé, ou dossier de destination non vide.",
     "ملف جزء FROST مرفوض: غير مقروء أو تالف أو لمفتاح آخر، أو مجلد الوجهة غير فارغ."),
    ("UOL-FROST-005", "Pas dans cet ordre : chaque signataire donne ses engagements une fois, le tour 1 se ferme à la première part, et le tour 2 attend le seuil.",
     "ليس بهذا الترتيب: كل موقّع يعطي التزاماته مرة واحدة، والجولة الأولى تُغلق عند أول جزء، والجولة الثانية تنتظر العتبة."),
    ("UOL-FROST-006", "Cette machine n'a pas les nonces secrets de ce signataire : faits ailleurs ou déjà utilisés. Reprenez au tour 1 avec une nouvelle PSBT.",
     "هذا الجهاز لا يحمل الأرقام العابرة السرية لهذا الموقّع: صُنعت في مكان آخر أو استُعملت. ابدأ من الجولة الأولى بـ PSBT جديدة."),
    ("UOL-FROST-007", "La transaction a changé entre les deux tours ; les nonces sont effacés sans servir. Reprenez au tour 1 avec la nouvelle PSBT.",
     "تغيّرت المعاملة بين الجولتين؛ مُحيت الأرقام العابرة دون استعمال. ابدأ من الجولة الأولى بـ PSBT الجديدة."),
    ("UOL-FROST-008", "Fichier de génération de clé refusé : illisible, d'un autre format, d'une autre clé (seuil, nombre, chaîne), ou adressé à un autre participant.",
     "ملف توليد المفتاح مرفوض: غير مقروء أو بصيغة أخرى أو لمفتاح آخر (العتبة، العدد، السلسلة)، أو موجّه إلى مشارك آخر."),
    ("UOL-FROST-009", "Un participant a envoyé une preuve ou une part qui ne correspond pas à son engagement ; le message dit lequel. La génération de clé s'arrête.",
     "أرسل أحد المشاركين إثباتاً أو جزءاً لا يطابق التزامه؛ الرسالة تذكر أيّهم. يتوقف توليد المفتاح."),
    ("UOL-FROST-010", "Une part chiffrée ne s'authentifie pas : elle a été modifiée, ou faite à partir d'autres fichiers du tour 1. Comparez les empreintes et recommencez.",
     "جزء مشفّر لا يُصادَق عليه: عُدّل، أو صُنع من ملفات أخرى للجولة الأولى. قارنوا البصمات وابدؤوا من جديد."),
    ("UOL-FROST-011", "Pas dans cet ordre : begin, puis round2 avec les fichiers du tour 1 de tous, puis finish avec ceux du tour 2 adressés à vous.",
     "ليس بهذا الترتيب: begin، ثم round2 بملفات الجولة الأولى للجميع، ثم finish بملفات الجولة الثانية الموجّهة إليك."),
    ("UOL-SPEND-001", "Plafond de dépense dépassé : cette signature ferait signer plus que le budget déclaré pour cette chaîne (montant et frais). Rien n'est rendu ni envoyé.",
     "تجاوز سقف الإنفاق: هذا التوقيع يجعل ما يُوقَّع أكثر من الميزانية المعلنة لهذه السلسلة (المبلغ والرسوم). لم يُعَد شيء ولم يُرسَل شيء."),
    ("UOL-SPEND-002", "Budget mal écrit : un nombre entier dans la plus petite unité de la chaîne (wei, satoshi, lamport), déclaré en tête du programme.",
     "ميزانية مكتوبة خطأ: عدد صحيح بأصغر وحدة للسلسلة (wei أو satoshi أو lamport)، يُعلَن في أول البرنامج."),
    ("UOL-SPEND-003", "Cette chaîne a un budget, et le montant de cette signature ne peut pas être lu : seuls les transferts au montant connu y sont signés.",
     "لهذه السلسلة ميزانية، ولا يمكن قراءة مبلغ هذا التوقيع: لا يُوقَّع عليها إلا تحويل معروف المبلغ."),
    ("UOL-SPEND-004", "Deux budgets pour la même chaîne : gardez-en un seul.",
     "ميزانيتان للسلسلة نفسها: احتفظ بواحدة فقط."),
    ("UOL-MUSIG-001", "Un des signataires a fourni une clé publique, un nonce ou une signature partielle invalide ; le message dit lequel. Rien n'est signé.",
     "قدّم أحد الموقّعين مفتاحاً عاماً أو رقماً عابراً أو توقيعاً جزئياً غير صالح؛ الرسالة تذكر أيّهم. لم يُوقَّع شيء."),
    ("UOL-MUSIG-002", "MuSig2 refusé : il faut au moins deux clés différentes, sur Bitcoin Taproot, et un nonce secret ne sert qu'une fois.",
     "MuSig2 مرفوض: يلزم مفتاحان مختلفان على الأقل، على بيتكوين Taproot، والرقم العابر السري يُستعمل مرة واحدة فقط."),
    ("UOL-MUSIG-003", "Plusieurs clés signent ensemble une transaction décrite par une table (destinataire, montant) ; des octets ou une PSBT sont signés par une seule clé.",
     "تُوقِّع عدة مفاتيح معاً معاملة موصوفة بجدول (المستلم، المبلغ)؛ أما البايتات أو PSBT فيوقّعها مفتاح واحد."),
    ("UOL-MUSIG-004", "Les participants MuSig2 inscrits dans la PSBT ne correspondent pas à l'adresse dépensée, ou leurs champs sont mal formés.",
     "مشاركو MuSig2 المسجلون في PSBT لا يطابقون العنوان المُنفَق، أو حقولهم مشوّهة."),
    ("UOL-MUSIG-005", "Pas encore : la signature attend le nonce de chaque signataire, et un signataire ne donne qu'un nonce par PSBT.",
     "ليس بعد: التوقيع ينتظر الرقم العابر لكل موقّع، والموقّع لا يعطي إلا رقماً عابراً واحداً لكل PSBT."),
    ("UOL-MUSIG-006", "Cette machine n'a pas le nonce secret de ce tour : il a été fait ailleurs ou déjà utilisé, et un nonce ne signe qu'une fois. Reprenez au tour 1.",
     "هذا الجهاز لا يحمل الرقم العابر السري لهذه الجولة: صُنع في مكان آخر أو استُعمل، والرقم العابر يوقّع مرة واحدة. ابدأ من الجولة الأولى."),
    ("UOL-MUSIG-007", "La transaction a changé entre les deux tours ; son nonce est effacé sans servir. Reprenez au tour 1 avec la nouvelle PSBT.",
     "تغيّرت المعاملة بين الجولتين؛ مُحي رقمها العابر دون استعمال. ابدأ من الجولة الأولى بـ PSBT الجديدة."),
    ("UOL-SHARE-001", "La phrase à partager n'est pas une phrase BIP-39 valide (mot, nombre de mots ou somme de contrôle).",
     "العبارة المراد تقسيمها ليست عبارة BIP-39 صالحة (كلمة أو عدد كلمات أو مجموع تحقق)."),
    ("UOL-SHARE-002", "Parts refusées : seuil impossible, part mal recopiée, pas assez de parts, ou parts de deux sauvegardes différentes.",
     "أجزاء مرفوضة: عتبة مستحيلة، أو جزء منسوخ بخطأ، أو أجزاء غير كافية، أو أجزاء من نسختين احتياطيتين مختلفتين."),
    ("UOL-SHARE-003", "Les parts Shamir sont faites par uol-signer, qui n'est pas compilé : lancez cargo build.",
     "أجزاء شامير يصنعها uol-signer، وهو غير مبني: نفّذ cargo build."),
    ("UOL-SHARE-004", "Plan de gardiens refusé : des groupes nommés (1 à 16), chacun avec un seuil et au plus 16 membres, et « need » le nombre de groupes qui suffisent.",
     "خطة الأوصياء مرفوضة: مجموعات مسماة (من 1 إلى 16)، لكل منها عتبة و16 عضواً على الأكثر، و« need » عدد المجموعات التي تكفي."),
    ("UOL-PSBT-009", "Montants impossibles : des sorties plus grandes que les entrées, ou plus de 21 millions de BTC. Rien n'est montré ni signé.",
     "مبالغ مستحيلة: مخرجات أكبر من المدخلات، أو أكثر من 21 مليون بيتكوين. لا يُعرض ولا يُوقَّع شيء."),
    ("UOL-PSBT-010", "Copies impossibles à fusionner : il en faut de 2 à 64, toutes de la même transaction.",
     "نسخ لا يمكن دمجها: يلزم من 2 إلى 64 نسخة، كلها للمعاملة نفسها."),
    ("UOL-PSBT-011", "Deux copies donnent deux valeurs différentes au même champ ; UOL ne choisit pas, rien n'est fusionné.",
     "نسختان تعطيان قيمتين مختلفتين للحقل نفسه؛ UOL لا يختار، ولا يُدمج شيء."),
    ("UOL-SPV-001", "Preuve de Merkle ou identifiant de transaction mal formé : rien ne peut être vérifié.",
     "إثبات ميركل أو معرّف المعاملة غير سليم: لا يمكن التحقق من شيء."),
    ("UOL-SPV-002", "Preuve de travail insuffisante, ou cible plus facile que ce que le réseau permet : le bloc n'est pas cru.",
     "إثبات عمل غير كافٍ، أو هدف أسهل مما تسمح به الشبكة: لا يُصدَّق الكتلة."),
    ("UOL-SPV-003", "L'arbre de Merkle ne correspond pas à l'en-tête du bloc, ou contient des éléments en trop.",
     "شجرة ميركل لا تطابق رأس الكتلة، أو تحتوي عناصر زائدة."),
    ("UOL-SPV-004", "La transaction n'est pas dans ce que la preuve désigne : son inclusion n'est pas prouvée.",
     "المعاملة ليست ضمن ما يعيّنه الإثبات: إدراجها غير مثبت."),
    ("UOL-SPV-005", "Un en-tête ne s'enchaîne pas au précédent : les confirmations annoncées ne sont pas prouvées.",
     "رأس لا يتسلسل مع سابقه: التأكيدات المعلنة غير مثبتة."),
    ("UOL-SPV-006", "inclusion prouve des transactions Bitcoin, EVM et Solana ; Litecoin et Dogecoin ne sont pas encore pris en charge.",
     "inclusion يثبت معاملات بيتكوين وEVM وسولانا؛ لايتكوين ودوجكوين غير مدعومتين بعد."),
    ("UOL-SPV-007", "Point de contrôle mal formé : {\"height\": ..., \"hash\": ...}, sur un réseau dont les règles d'en-têtes sont écrites (mainnet, testnet3, testnet4, signet, regtest).",
     "نقطة تحقق غير سليمة: {\"height\": ..., \"hash\": ...}، على شبكة كُتبت قواعد رؤوسها (mainnet وtestnet3 وtestnet4 وsignet وregtest)."),
    ("UOL-SPV-008", "Aucun nœud n'a servi, depuis le point de contrôle, une chaîne qui respecte les règles de consensus des en-têtes : difficulté, temps médian, ou chaîne qui ne passe pas par le point de contrôle.",
     "لم تقدّم أي عقدة، انطلاقًا من نقطة التحقق، سلسلة تحترم قواعد إجماع الرؤوس: الصعوبة، أو الزمن الوسيط، أو سلسلة لا تمر بنقطة التحقق."),
    ("UOL-SPV-009", "Le bloc de la transaction n'est pas sur la chaîne au plus de travail au-dessus du point de contrôle.",
     "كتلة المعاملة ليست على السلسلة ذات العمل الأكبر فوق نقطة التحقق."),
    ("UOL-SPV-010", "Ce que le nœud a donné n'est pas une transaction Solana lisible (version héritée ou 0), ou la signature demandée est mal formée.",
     "ما أعطته العقدة ليس معاملة سولانا مقروءة (قديمة أو الإصدار 0)، أو التوقيع المطلوب غير سليم."),
    ("UOL-SPV-011", "Une signature exigée par le message ne vérifie pas, ou la transaction n'est pas celle que la signature demandée désigne.",
     "توقيع تطلبه الرسالة لا يتحقق، أو المعاملة ليست التي يعيّنها التوقيع المطلوب."),
    ("UOL-SPV-012", "Aucun point d'accès ne connaît cette transaction comme finalisée : elle est inconnue, pas encore finalisée, ou hors de l'historique gardé.",
     "لا نقطة وصول تعرف هذه المعاملة منتهية: مجهولة، أو لم تُنهَ بعد، أو خارج السجل المحفوظ."),
    ("UOL-SPV-013", "Les points d'accès ne donnent pas la même transaction, le même slot ou le même résultat : rien n'est cru.",
     "نقاط الوصول لا تعطي نفس المعاملة أو نفس الخانة الزمنية أو نفس النتيجة: لا يُصدَّق شيء."),
    ("UOL-SPV-014", "Une inclusion Solana ne prend pas de troisième argument : Solana n'a pas de client léger auquel l'ancrer.",
     "إثبات إدراج سولانا لا يأخذ وسيطًا ثالثًا: ليس لسولانا عميل خفيف يُربط به."),
    ("UOL-REORG-001", "Solana confirme par racine : une tranche enracinée ne se réorganise pas. Lisez en engagement finalized.",
     "سولانا تؤكد بالجذر: الشريحة المتجذرة لا يُعاد تنظيمها. اقرأ بالتزام finalized."),
    ("UOL-REORG-002", "reorg attend un relevé fait par sommet(nœud) : gardez ce relevé, puis comparez plus tard.",
     "reorg ينتظر سجلاً من قمة(عقدة): احتفظ بذلك السجل ثم قارن لاحقاً."),
    ("UOL-PROOF-101", "Donnée RLP mal formée dans la preuve EIP-1186 : rien n'est cru.",
     "بيانات RLP غير سليمة في إثبات EIP-1186: لا يُصدَّق شيء."),
    ("UOL-PROOF-102", "Un nœud de la preuve ne correspond pas à son parent ou à la racine d'état : la preuve est refusée.",
     "عقدة في الإثبات لا تطابق أصلها أو جذر الحالة: الإثبات مرفوض."),
    ("UOL-PROOF-103", "Les champs du bloc ne donnent pas son hash : sa racine d'état n'est pas crue.",
     "حقول الكتلة لا تعطي تجزئتها: لا يُصدَّق جذر حالتها."),
    ("UOL-PROOF-104", "Le compte ou la case prouvés ne sont pas ce que le nœud annonce.",
     "الحساب أو الخانة المثبتة ليست ما تعلنه العقدة."),
    ("UOL-PROOF-105", "account_proof prouve un état EVM ; pour Bitcoin, utilisez inclusion.",
     "account_proof يثبت حالة EVM؛ أما لبيتكوين فاستعمل inclusion."),
    ("UOL-PROOF-106", "Le bloc du nœud à ce numéro n'est pas celui que le client léger a vérifié : la preuve n'est pas lue.",
     "كتلة العقدة عند هذا الرقم ليست التي تحقق منها العميل الخفيف: لا يُقرأ الإثبات."),
    ("UOL-PROOF-107", "Une transaction ou un reçu d'un type que UOL ne sait pas encoder (types 0 à 4), ou à qui il manque un champ.",
     "معاملة أو إيصال من نوع لا يعرف UOL ترميزه (الأنواع 0 إلى 4)، أو ينقصه حقل."),
    ("UOL-PROOF-108", "Les transactions du bloc ne redonnent pas leurs hashes ou sa racine des transactions, ou la transaction n'y est pas.",
     "معاملات الكتلة لا تعطي تجزئاتها أو جذر معاملاتها، أو المعاملة ليست فيها."),
    ("UOL-PROOF-109", "Les reçus ne redonnent pas la racine des reçus du bloc : le statut et les journaux annoncés ne sont pas crus.",
     "الإيصالات لا تعطي جذر إيصالات الكتلة: الحالة والسجلات المعلنة غير موثوقة."),
    ("UOL-PROOF-110", "Le bloc n'est pas relié par ses parents au bloc que le client léger a vérifié, ou il vient après lui.",
     "الكتلة غير مرتبطة عبر آبائها بالكتلة التي تحقق منها العميل الخفيف، أو تأتي بعدها."),
];

/// The locales this build speaks.
pub const LOCALES: &[&str] = &["en", "fr", "ar"];

/// (group, French, Arabic)
const GROUPS: &[(&str, &str, &str)] = &[
    ("LC", "Client léger Ethereum refusé : une donnée du nœud de consensus est mal formée, le bootstrap n'est pas le bloc de confiance, une mise à jour est hors d'ordre ou sans nouveauté, une preuve de Merkle ne mène pas à l'état signé, ou la signature BLS du comité de synchronisation ne vérifie pas.",
     "العميل الخفيف لإيثريوم مرفوض: معطى من عقدة الإجماع غير سليم، أو نقطة البداية ليست الكتلة الموثوقة، أو التحديث خارج الترتيب أو لا جديد فيه، أو إثبات ميركل لا يقود إلى الحالة الموقَّعة، أو توقيع BLS للجنة المزامنة لا يتحقق."),
    ("PATCH", "Le programme à corriger n'a pas pu être lu : fichier absent, illisible ou de plus de 1 Mio.",
     "تعذّرت قراءة البرنامج المراد إصلاحه: الملف غير موجود أو غير مقروء أو يتجاوز 1 ميبيبايت."),
    ("PQ", "Coffre post-quantique refusé : la phrase du coffre n'est pas une phrase BIP-39 valide, la clé du coffre est mal formée, le texte est vide ou dépasse 4096 octets, ou la boîte ne s'ouvre pas avec cette phrase (autre coffre, ou boîte modifiée) ; ou exposure sur une chaîne dont UOL ne lit pas les adresses.",
     "خزنة ما بعد الكم مرفوضة: عبارة الخزنة ليست عبارة BIP-39 صحيحة، أو مفتاح الخزنة غير سليم، أو النص فارغ أو يتجاوز 4096 بايت، أو الصندوق لا يُفتح بهذه العبارة (خزنة أخرى، أو صندوق معدَّل)؛ أو exposure على سلسلة لا يقرأ UOL عناوينها."),
    ("ZK", "Preuve à divulgation nulle refusée : une preuve Groth16 sur BN254 ou BLS12-381, au format de snarkjs (clé de vérification, preuve, entrées publiques en chaînes décimales), avec des points sur leur courbe et dans leur sous-groupe et des entrées sous l'ordre du groupe ; ou une preuve KZG (EIP-4844) sans configuration de confiance déclarée dans le programme, ou dont un point ou un élément du corps est mal formé.",
     "إثبات المعرفة الصفرية مرفوض: إثبات Groth16 على BN254 أو BLS12-381 بصيغة snarkjs (مفتاح التحقق والإثبات والمدخلات العامة كسلاسل عشرية)، بنقاط على منحناها وفي زمرتها الجزئية ومدخلات أصغر من رتبة الزمرة؛ أو إثبات KZG (EIP-4844) بلا إعداد موثوق مُعلن في البرنامج، أو بنقطة أو عنصر حقل غير سليم."),
    ("ADDR", "Adresse refusée : son checksum, son réseau ou son type ne correspond pas à la chaîne. Vérifiez l'adresse avant de signer.",
     "عنوان مرفوض: المجموع الاختباري أو الشبكة أو النوع لا يطابق السلسلة. تحقّق من العنوان قبل التوقيع."),
    ("ABI", "Appel de contrat refusé : signature ABI invalide, argument qui ne correspond pas à son type, réponse du nœud mal formée, contrat qui annule l'appel, chaîne sans contrats EVM, ou plage de blocs trop grande.",
     "استدعاء عقد مرفوض: توقيع ABI غير صالح، أو وسيط لا يطابق نوعه، أو رد عقدة مشوّه، أو عقد يلغي الاستدعاء، أو سلسلة بلا عقود EVM، أو نطاق كتل كبير جدًا."),
    ("SPEND", "Plafond de dépense : budget dépassé, mal écrit, déclaré deux fois, ou signature au montant illisible sur une chaîne qui a un budget.",
     "سقف الإنفاق: ميزانية متجاوزة أو مكتوبة خطأ أو معلنة مرتين، أو توقيع غير مقروء المبلغ على سلسلة لها ميزانية."),
    ("EXPL", "Explorateur refusé : le programme ne déclare aucun nœud, un nœud est sur une chaîne qu'explorerlab ne lit pas, ou deux nœuds sont sur le même réseau.",
     "المستكشف مرفوض: البرنامج لا يعلن أي عقدة، أو عقدة على سلسلة لا يقرؤها explorerlab، أو عقدتان على الشبكة نفسها."),
    ("DBG", "Exécution arrêtée depuis le débogueur (commande quit) : rien après cette ligne n'a été exécuté.",
     "توقف التنفيذ من المنقّح (أمر quit): لم يُنفَّذ شيء بعد هذا السطر."),
    ("AUDIT", "Audit de courbe refusé : curvecheck et l'audit intégré donnent deux réponses différentes à la même question (paramètres, primalité du corps ou de l'ordre, petit degré de plongement, sécurité générique). L'un des deux, ou la table de UOL, est faux : rien n'est tranché.",
     "تدقيق المنحنى مرفوض: curvecheck والتدقيق المدمج يعطيان جوابين مختلفين عن السؤال نفسه (المعاملات، أو أولية الحقل أو الرتبة، أو درجة تضمين صغيرة، أو الأمان العام). أحدهما، أو جدول UOL، خاطئ: لا يُرجَّح أحدهما على الآخر."),
    ("ATTEST", "Attestation refusée : fichier modifié depuis la signature, signataire ou clé ML-DSA non fiables, signature invalide, ou --strict-pqc sans clé ML-DSA de confiance.",
     "شهادة مرفوضة: ملف تغيّر بعد توقيعه، أو موقّع أو مفتاح ML-DSA غير موثوق، أو توقيع غير صالح، أو --strict-pqc دون مفتاح ML-DSA موثوق."),
    ("AGENT", "Agent refusé : budget dépassé, mode trop élevé, agent imbriqué, appel incorrect, ou mémoire d'agent hors d'un agent, avec un secret, ou illisible ; ou plan refusé : proposé ou exécuté dans un agent, modifié après sa proposition, déjà exécuté, étape hors du mode de l'agent ou qui signe, ou budget du plan épuisé ; ou message refusé : secret, clé ou flux dans le message, destinataire inconnu, boîte pleine ou message trop long, agent en mode sign, ou envoyé pendant une proposition ; ou ordonnancement refusé : dans un agent, liste qui n'est pas faite de lancements d'agents distincts, ou nombre de tours hors limites.",
     "وكيل مرفوض: تجاوز الميزانية أو وضع أعلى من البرنامج أو وكيل متداخل أو استدعاء غير صحيح، أو ذاكرة وكيل خارج وكيل أو مع سر أو غير مقروءة؛ أو خطة مرفوضة: اقتُرحت أو نُفّذت داخل وكيل، أو عُدّلت بعد اقتراحها، أو نُفّذت من قبل، أو فيها خطوة خارج وضع الوكيل أو توقّع، أو نفدت ميزانيتها؛ أو رسالة مرفوضة: سر أو مفتاح أو تدفق في الرسالة، أو مستلم غير معروف، أو صندوق ممتلئ أو رسالة طويلة جدًا، أو وكيل في وضع التوقيع، أو أُرسلت أثناء اقتراح؛ أو جدولة مرفوضة: داخل وكيل، أو قائمة ليست إطلاقات لوكلاء مختلفين، أو عدد جولات خارج الحدود."),
    ("AIRGAP", "Mode air-gap : aucun appel réseau n'est permis dans cette exécution.",
     "وضع العزل: لا يُسمح بأي اتصال بالشبكة في هذا التشغيل."),
    ("ARITY", "Mauvais nombre d'arguments pour cette fonction.",
     "عدد الوسائط غير صحيح لهذه الدالة."),
    ("BIND", "Appel depuis un autre langage refusé : valeur ou fonction non représentable.",
     "استدعاء من لغة أخرى مرفوض: قيمة أو دالة لا يمكن تمثيلها."),
    ("CAP", "Capacité refusée : capacité au-dessus du mode du programme ou de l'agent, nom inconnu, appel qui demande une capacité que la fonction ou l'agent n'a pas déclarée (vu avant l'exécution ou pendant), fonction @zone(secure) appelée hors d'une zone sécurisée, ou zone inconnue.",
     "صلاحية مرفوضة: صلاحية أعلى من وضع البرنامج أو الوكيل، أو اسم غير معروف، أو استدعاء يحتاج صلاحية لم تعلنها الدالة أو الوكيل (قبل التشغيل أو أثناءه)، أو دالة @zone(secure) استُدعيت خارج منطقة آمنة، أو منطقة غير معروفة."),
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
    ("FROST", "Signature FROST k-sur-n refusée : part invalide d'un signataire, seuil non atteint, fichier de part abîmé, ou tours dans le mauvais ordre.",
     "توقيع FROST (ك من ن) مرفوض: جزء غير صالح من أحد الموقّعين، أو العتبة لم تُبلغ، أو ملف جزء تالف، أو الجولات بترتيب خاطئ."),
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
    ("MUSIG", "MuSig2 refusé : clé, nonce ou signature partielle invalide d'un signataire, moins de deux clés, ou nonce secret déjà utilisé.",
     "MuSig2 مرفوض: مفتاح أو رقم عابر أو توقيع جزئي غير صالح من أحد الموقّعين، أو أقل من مفتاحين، أو رقم عابر سري مستعمل."),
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
    ("SECRET", "Une valeur @secret, ou faite à partir d'un secret, ne peut décider d'une branche, servir d'index, ni être envoyée à un nœud ou mise dans une transaction ; une phrase doit être annotée.",
     "القيمة السرية، أو المصنوعة من سر، لا تقرّر فرعًا ولا تُستخدم فهرسًا ولا تُرسَل إلى عقدة ولا توضع في معاملة؛ ويجب وسم العبارة بـ @secret."),
    ("SHARE", "Sauvegarde en parts refusée : phrase invalide, seuil impossible, part mal recopiée ou pas assez de parts.",
     "نسخ احتياطي بالأجزاء مرفوض: عبارة غير صالحة، أو عتبة مستحيلة، أو جزء منسوخ بخطأ، أو أجزاء غير كافية."),
    ("SIM", "La simulation du nœud échoue : la transaction serait rejetée ; rien n'a été envoyé.",
     "فشلت محاكاة العقدة: كانت المعاملة ستُرفض؛ لم يُرسَل شيء."),
    ("TRY", "try et secure ne se mélangent pas : un refus attrapé devient une donnée, et ceux d'un bloc secure y restent.",
     "try و secure لا يجتمعان: الرفض الملتقط يصبح بيانات، ورفض كتلة آمنة يبقى داخلها."),
    ("WAIT", "Attente refusée : empreinte de transaction mal formée pour sa chaîne, nombre de confirmations hors de 1 à 1000, durée hors de 0 à 3600 secondes, ou réponse du nœud illisible.",
     "انتظار مرفوض: بصمة معاملة غير صالحة لسلسلتها، أو عدد تأكيدات خارج 1 إلى 1000، أو مدة خارج 0 إلى 3600 ثانية، أو جواب عقدة غير مقروء."),
    ("UR", "QR refusé : texte « ur: » illisible ou somme de contrôle fausse, QR animé dont les parties lues ne suffisent pas ou viennent de deux messages, CBOR mal formé, demande qui n'est pas une transaction EIP-1559 simple pour cette clé et ce réseau, ou signature qui n'est pas celle de l'adresse demandée.",
     "رمز QR مرفوض: نص « ur: » غير مقروء أو مجموع تحقق خاطئ، أو QR متحرك أجزاؤه المقروءة لا تكفي أو تعود إلى رسالتين، أو CBOR غير سليم، أو طلب ليس معاملة EIP-1559 بسيطة لهذا المفتاح وهذه الشبكة، أو توقيع ليس لعنوان الطلب."),
    ("TYPED", "Données typées (EIP-712) refusées : mal formées, sans identifiant de chaîne ou pour une autre chaîne, ou bien un permis ou un ordre de place de marché, qui laisse quelqu'un déplacer vos actifs sans transaction de votre part : écrivez « approval »: true si c'est voulu.",
     "بيانات مُنمَّطة (EIP-712) مرفوضة: غير سليمة، أو بلا معرّف سلسلة أو لسلسلة أخرى، أو تصريح أو أمر في سوق يتيح لغيرك نقل أصولك دون معاملة منك: اكتب « approval »: true إن كان ذلك مقصودًا."),
    ("MSG", "Message refusé : un message à signer est donné en hexadécimal, non vide, d'au plus 65 515 octets ; sur Solana c'est du texte (UTF-8) ; une adresse Taproot se signe avec BIP-322 sur Bitcoin seulement ; une preuve BIP-322 mal formée est refusée. Un message n'est jamais signé comme une empreinte nue, qui pourrait être celle d'une transaction.",
     "رسالة مرفوضة: الرسالة المراد توقيعها تُعطى بالست عشري، غير فارغة، وبحد أقصى 65515 بايت؛ وعلى سولانا تكون نصًا (UTF-8)؛ وعنوان Taproot يُوقَّع بـ BIP-322 على بيتكوين فقط؛ ويُرفض إثبات BIP-322 غير سليم. ولا تُوقَّع الرسالة أبدًا كبصمة مجردة قد تكون بصمة معاملة."),
    ("STREAM", "Flux refusé : un flux lit des « blocks » ou des « events » (EVM, avec un contrat et un événement), sur 1 à 16 nœuds, au plus 10 000 éléments et 3600 secondes ; ou un nœud a répondu un autre bloc que celui demandé.",
     "تدفق مرفوض: التدفق يقرأ « blocks » أو « events » (EVM، مع عقد وحدث)، من 1 إلى 16 عقدة، وبحد أقصى 10000 عنصر و3600 ثانية؛ أو أجابت عقدة بكتلة غير المطلوبة."),
    ("TOKEN", "Jetons refusés : chaîne sans norme de jeton lue par UOL (EVM et Solana en ont), plage de blocs hors de 1 à 10 000 ou trop de transferts ou de contrats, ou réponse du nœud illisible.",
     "رموز مرفوضة: سلسلة بلا معيار رموز يقرؤه UOL (لـEVM وSolana معيار)، أو مدى كتل خارج 1 إلى 10000 أو تحويلات أو عقود أكثر من اللازم، أو جواب عقدة غير مقروء."),
    ("APPROVE", "Autorisation refusée : une transaction qui permet à un autre de dépenser vos jetons sans limite, toute une collection, ou au profit d'une adresse sans code doit le dire (« unlimited_approval », « approve_all », « spender_is_account ») ; ou plage de blocs ou réponse du nœud hors des règles.",
     "إذن مرفوض: معاملة تسمح لغيرك بإنفاق رموزك بلا حد، أو بمجموعة كاملة، أو لعنوان بلا شيفرة يجب أن تصرّح بذلك (« unlimited_approval » أو « approve_all » أو « spender_is_account »)؛ أو مدى كتل أو جواب عقدة خارج القواعد."),
    ("CHECKUP", "Bilan refusé : il lit des comptes EVM (code, autorisations, jetons) ; Bitcoin et Solana n'ont pas ces risques sous cette forme.",
     "فحص مرفوض: يقرأ حسابات EVM (الشيفرة والأذونات والرموز)؛ ليست لـBitcoin وSolana هذه المخاطر بهذا الشكل."),
    ("MODEL", "Modèle refusé : un modèle tourne sur cette machine (127.0.0.1, ::1 ou localhost), se déclare avant d'être interrogé, ne sert jamais un programme qui signe, et sa requête ou sa réponse sort des limites.",
     "نموذج مرفوض: النموذج يعمل على هذا الجهاز (127.0.0.1 أو ::1 أو localhost)، ويُعلَن قبل سؤاله، ولا يخدم أبداً برنامجاً يوقّع، أو طلبه أو جوابه خارج الحدود."),
    ("ROTATE", "Rotation refusée : rien à déplacer après les frais, preuve illisible, transfert qui n'est pas simple (données ou contrat), ou la même clé des deux côtés.",
     "تبديل مرفوض: لا شيء يُنقل بعد الرسوم، أو إثبات غير مقروء، أو تحويل غير بسيط (بيانات أو عقد)، أو المفتاح نفسه في الطرفين."),
    ("TYPE", "Type inconnu, ou prévu par la spécification mais pas encore implémenté.",
     "نوع مجهول، أو منصوص عليه في المواصفة لكنه غير مُنفَّذ بعد."),
];

/// The refusal groups that have a translation, for the test that keeps the
/// table complete.
/// The codes that have their own explanation.
pub fn codes() -> Vec<&'static str> {
    CODES.iter().map(|c| c.0).collect()
}

pub fn groups() -> Vec<&'static str> {
    GROUPS.iter().map(|g| g.0).collect()
}

/// The `UOL-GROUP-NNN` code a message is about, if any: the first one, except
/// that `UOL-RPC-007` (the sidecar refused) gives way to the code the sidecar
/// gave, which says why.
pub fn code_in(text: &str) -> Option<&str> {
    let first = first_code(text)?;
    if first == "UOL-RPC-007" {
        let after = &text[text.find(first)? + first.len()..];
        if let Some(inner) = first_code(after) {
            return Some(inner);
        }
    }
    Some(first)
}

fn first_code(text: &str) -> Option<&str> {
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
    if let Some(row) = CODES.iter().find(|c| c.0 == code) {
        return match locale {
            "fr" => Some(row.1),
            "ar" => Some(row.2),
            _ => None,
        };
    }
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
