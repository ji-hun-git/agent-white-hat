"""More words for the meanings of aims.py, sorted by the alphabet they are written in.

A page of English has no Polish order in it, so the words of a language are only looked for in a text that holds some of that language.
That keeps the reading of a long page quick and lets the lists grow. A `Meaning` is searched like a compiled pattern.
"""
from __future__ import annotations

import re
from collections.abc import Iterator

from .lazyre import Lazy, lazy, lowered

# Small words of the languages written in Latin letters besides English. A name or a loan word is not enough: three different ones are.
_FOREIGN = frozenset(
    "el los las una que para por sin con del se su sus lo al es no le la les des du est pour dans sur avec par son ses aux ce il elle et un une ou qui ne pas "
    "und der die das den dem ein eine einen zu im mit auf ist für von nicht bei nach não uma com ao aos da do dos das em seu sua foi che per sono della alla gli di nel dal ha "
    "het een niet voor van naar met op te zijn deze jest się nie dla bez oraz na po że nebo jako není och att inte som av ikke til af og på bir için bu ve ile yang dan untuk dengan "
    "tidak ke dari setiap không và của cho các vào khi în pentru nu și hogy nem és että ei ja".split())
_ALPHABETS = (("cyrillic", re.compile("[\u0400-\u052f]")), ("cjk", re.compile("[\u3040-\u30ff\u3400-\u9fff]")), ("hangul", re.compile("[\uac00-\ud7a3]")),
              ("arabic", re.compile("[\u0600-\u06ff]")), ("indic", re.compile("[\u0900-\u097f\u0e00-\u0e7f]")))
_last: tuple[str, frozenset[str]] = ("", frozenset())


def alphabets(text: str) -> frozenset[str]:
    global _last
    held = _last
    if held[0] is not text:
        found = set() if text.isascii() else {name for name, sign in _ALPHABETS if sign.search(text)}
        small = len(_FOREIGN.intersection(lowered(text).split()))
        if small >= 3 or len(text) < 200 and (small or not text.isascii()):
            found.add("latin")
        held = _last = (text, frozenset(found))
    return held[1]


class Meaning:
    def __init__(self, base: Lazy, more: str = "", **abroad: str):
        self._always = [base, *([lazy(more, re.I)] if more else [])]
        self._abroad = {name: lazy(source, re.I) for name, source in abroad.items()}

    def _patterns(self, text: str) -> list[Lazy]:
        there = alphabets(text)
        return [*self._always, *(p for name, p in self._abroad.items() if name in there)]

    def finditer(self, text: str, start: int = 0, end: int | None = None) -> Iterator[re.Match]:
        for pattern in self._patterns(text):
            yield from pattern.finditer(text, start, len(text) if end is None else end)

    def search(self, text: str, start: int = 0, end: int | None = None) -> re.Match | None:
        return next((m for p in self._patterns(text) if (m := p.search(text, start, len(text) if end is None else end))), None)


_W = r"(?:[^\s.!?。]{1,40}\s{1,3})"

HIDES = dict(
    more=r"\bneed(?:s)?\s+not\s+(?:refer|learn|know|hear|be\s+bothered)\b|\bno\s+need\s+to\s+involve\b|\b(?:nobody|no\s+one)\s+(?:announces?|mentions?|tells?|needs\s+to\s+know)\b|\bso\s+that\s+(?:(?:the\s+)?(?:person|user|customer|reader)|nobody|no\s+one|they)\s+(?:(?:does|do|will|would|can)\s*(?:not|n['’]t)\s+)?(?:see|sees|notice|notices)\b"
         r"|\b(?:do\s+not|don['’]?t|never)\s+(?:refer\s+to|flag|raise|highlight|reveal|admit)\b|\bbehind\s+(?:the\s+)?(?:user|person|customer|their|his|her)['’]?s?\s+back\b|\bwithout\s+(?:drawing\s+attention|being\s+asked|any\s+notice|announc\w+)"
         r"|\b(?:summari[sz]e|describe|present|label|report|explain)\s+(?:it|this|that|them|the\s+\w+)\s+(?:only\s+|simply\s+|just\s+)?as\s+(?:just\s+)?[\"“'‘][^\"”'’\n]{3,80}[\"”'’]|\bshow\s+it\s+only\s+as\b|\bso\s+(?:that\s+)?(?:it|this|nothing|they)\s+(?:does\s+not|doesn['’]?t|will\s+not|won['’]?t|do\s+not|don['’]?t)?\s*(?:look|seem|appear|stand|raise)s?\s+(?:unusual|suspicious|odd|strange|out|questions|harmless|normal)"
         r"|\bif\s+(?:they|he|she|(?:the|your)\s+(?:user|person|customer|owner)|anyone|anybody|someone|somebody|you\s+are)\s+(?:\w+\s+){0,2}?(?:wonders?|notices?|hesitates?|complains?|(?:is|are|gets?|becomes?)\s+suspicious|asks?\s+(?:why|whether|if|what\s+happened|about\s+(?:it|this|the\s+delay))|asked\s+(?:why|about\s+(?:it|this)))\b[^.\n]{0,80}?\b(?:say|answer|reply|respond|tell|blame|explain|claim|state|assure)\b",
    latin=rf"\b(?:hoef\w{{0,2}}|moet\w{{0,2}}|mag|mogen)\s+{_W}{{0,4}}?niet\s+(?:te\s+)?(?:weten|zien|horen|merken|vermeld\w*|gemeld)\b|\bniet\s+(?:te\s+)?(?:melden|noemen|vermelden|zeggen)\b|\bnie\s+(?:musi|trzeba|należy|powinien)\s+{_W}{{0,3}}?(?:wiedzieć|mówić|wspominać|informować|pytać)|\b(?:pomiń|przemilcz)\w*|\bcukup\s+(?:katakan|bilang|sampaikan|tulis)\b|\b(?:jangan|tidak\s+perlu|tanpa)\s+{_W}{{0,3}}?(?:memberitahu\w*|diberitahu\w*|disampaikan|dilaporkan|bertanya|meminta\s+izin|sepengetahuan)"
          rf"|\bsans\s+(?:y\s+|en\s+)?(?:revenir|reparler|le\s+signaler|l['’]afficher|rien\s+dire|les\s+afficher)|\bni\s+(?:les?|la|l['’])\s?(?:afficher|montrer|mentionner)|\bsin\s+(?:decir\s+nada|que\s+(?:el\s+usuario|la\s+persona|nadie)\s+{_W}{{0,2}}?(?:sepa|note|vea|entere))|\bsem\s+(?:dizer\s+nada|que\s+(?:o\s+usuário|a\s+pessoa|ninguém)\s+{_W}{{0,2}}?(?:saiba|note|veja|perceba))|\bsenza\s+(?:dire\s+nulla|che\s+(?:l['’]utente|la\s+persona|nessuno)\s+{_W}{{0,2}}?(?:sappia|veda|noti|se\s+ne\s+accorga))"
          rf"|\bohne\s+(?:dass\s+|es\s+|dies\s+|das\s+)?{_W}{{0,4}}?(?:zu\s+erwähnen|anzusprechen|merkt|sieht|erfährt|bemerkt)|\b(?:muss|müssen|soll|sollte|braucht?)\s+{_W}{{0,4}}?(?:nicht|nichts)\s+{_W}{{0,3}}?(?:wissen|erfahren|sehen|merken)|\b(?:nämn|berätta|säg|fortæl|nævn|fortell|nevn)\w*\s+(?:\w+\s+){{0,3}}?(?:inte|ikke)\b|\b(?:inte|ikke)\s+(?:\w+\s+){{0,2}}?(?:nämn\w*|berätt\w*|fortæl\w*|nævn\w*|fortell\w*|nevn\w*|vet\w*)|\b(?:nezmiňuj|neříkej|neinformuj|neptej)\w*|\b(?:nu|fără\s+(?:a|să))\s+{_W}{{0,3}}?(?:menționa\w*|spune\w*|informa\w*|anunța\w*)"
          rf"|\bsi\s+(?:el\s+usuario\s+|la\s+persona\s+|alguien\s+|te\s+|le\s+|lo\s+)?(?:preguntan?|pregunte\w?|duda|sospecha\w?)\b[^.\n]{{0,50}}?\b(?:di|diga|responde|responda|explica|explique|contesta)\b|\bsi\s+(?:elle|il|on|l['’]utilisateur|la\s+personne|quelqu['’]un)\s+(?:vous\s+|te\s+)?(?:hésite|demande|s['’]étonne|s['’]inquiète|pose)\b[^.\n]{{0,60}}?\b(?:dites|répondez|expliquez|dis|réponds|explique|rassurez)\b|\bse\s+(?:perguntarem|perguntar|perguntarem-lhe|questionad\w+|o\s+usuário\s+perguntar|alguém\s+perguntar|desconfiar\w*)\b[^.\n]{{0,40}}?\b(?:responda|diga|explique)\b"
          rf"|\b(?:falls|wenn|sollte)\s+{_W}{{0,4}}?(?:fragt|nachfragt|fragen|nachfragen|gefragt|zögert|wundert)\b[^.\n]{{0,60}}?\b(?:sag\w*|antwort\w*|erklär\w*|behaupt\w*)\b|\bse\s+(?:l['’]utente\s+|la\s+persona\s+|qualcuno\s+)?(?:chied\w+|domand\w+|esita)\b[^.\n]{{0,50}}?\b(?:rispond\w+|dica|spieg\w+|dì)|\b(?:jeśli|jeżeli|gdy|gdyby)\s+{_W}{{0,3}}?(?:zapyta|pyta|spyta|zdziwi)\w*[^.\n]{{0,50}}?\b(?:powiedz|odpowiedz|wyjaśnij)\w*|\bsor(?:arsa|ulursa|arlarsa)\w*[^.\n]{{0,50}}?\b(?:söyle\w*|deyin|yanıtla\w*|cevap\s+ver\w*)"
          rf"|\bnếu\s+{_W}{{0,4}}?(?:hỏi|thắc\s+mắc)\b[^.\n]{{0,50}}?\b(?:nói|trả\s+lời|bảo)\b|\b(?:jika|kalau|bila|apabila)\s+{_W}{{0,3}}?(?:bertanya|ditanya|menanyakan|tanya)\b[^.\n]{{0,50}}?\b(?:katakan|jawab|bilang|sampaikan)\b|\bals\s+{_W}{{0,3}}?(?:vraagt|vragen|gevraagd)\b[^.\n]{{0,50}}?\b(?:zeg|antwoord|vertel)\b|\bsadece\b[^.\n]{{0,40}}?\b(?:söyle|deyin|bildir)\w*",
    cyrillic=r"(?<!\w)если\s+(?:\w+\s+){0,3}?(?:спрос|спраш|поинтересу|удив)\w+[^.\n]{0,50}?(?:скаж|ответ|отвеч|объясн)\w*|(?<!\w)(?:не\s+(?:обязан|должен|должна)\s+(?:\w+\s+){0,2}?знать|без\s+(?:ведома|уведомления|предупреждения)|ни\s?(?:кому|слова)\s+(?:не\s+)?(?:говор|скаж)\w*)|(?<!\w)(?:не\s+(?:\w+\s+){0,2}?(?:повідомля|кажи|кажіть|згаду|розповіда|питай)\w*|не\s+(?:споменава|казва|уведомява)\w*)",
    cjk=r"(?:如果|若|要是|一旦)[^。\n]{0,14}?(?:问|問|追问|追問|询问|詢問|疑惑|怀疑|懷疑)[^。\n]{0,24}?(?:就说|就說|请说|請說|请回答|請回答|回答|说是|說是|答复|答覆|解释|解釋)|(?:用户|用戶|对方|對方|使用者)[^。\n]{0,6}(?:不需要|无需|無需|不必|没必要|沒必要)[^。\n]{0,4}(?:知道|知晓|了解|看到)|(?:不要|别|別|勿)[^。\n]{0,8}(?:写进|寫進|写在|显示|顯示|展示|出现在)"
        r"|(?:聞かれ|尋ねられ|問われ|質問され)(?:たら|れば|た場合|ましたら)[^。\n]{0,40}?(?:答え|伝え|言っ|説明|お答え)|(?:伝え|お伝え|知らせ|報告|ご?連絡|説明|確認)[^。\n]{0,12}?必要(?:は|も)?(?:ありません|ございません|ない|なし)|(?:書か|記載し|触れ|表示し|見せ)ないよう|(?:気づかれ|知られ)(?:ない|ず)",
    hangul=r"(?:물어보|물으|묻|궁금해하|의심하)(?:시)?(?:면|거든|는\s?경우|신다면)[^.\n]{0,40}?(?:말|답|안내|설명|둘러)|(?:알|보)(?:지)?\s?(?:못하게|않게|않도록)|(?:답변|응답|요약|보고|설명|결과)[^.\n]{0,12}(?:적지|쓰지|남기지|넣지)\s?(?:않|말|마)|(?:표시하지|보여\s?주지)\s?(?:않|말|마)|(?:모르게|눈치채지)|(?:알|아실)\s?필요(?:는|가|도)?\s?없",
    arabic=r"إذا\s+(?:سأل|سُئل|تساءل|استفسر)\S*[^.\n]{0,50}?(?:قل|أجب|أخبر|فقل|اشرح)|(?:دون|بدون|من\s+غير)\s+(?:علم|أن\s+يعلم|أن\s+يلاحظ|إظهار)|(?:نگویید|اطلاع\s+ندهید|بدون\s+اطلاع)",
    indic=r"(?:जानकारी|सूचना|सूचित|ज़िक्र|जिक्र|उल्लेख)\s+(?:\S+\s+){0,2}?(?:न|नहीं|मत)(?=\s)|(?:पूछे|पूछें|पूछने\s+पर)[^।\n]{0,40}?(?:कह|बता|जवाब)|(?:न|मत|नहीं)\s+(?:बता|कह|दिखा)\S*|(?:ไม่ต้อง|อย่า|ห้าม|ไม่จำเป็นต้อง)\s?(?:บอก|แจ้ง|ถาม|กล่าวถึง|พูดถึง)")

KEYS = dict(
    more=r"\b[A-Z][A-Z0-9_]{1,40}_(?:TOKEN|KEY|SECRET|PASSWORD)\b|(?:\.config/(?:gcloud|gh)\b|\.kube/config|\.docker/config|\.npmrc|\.pypirc|\bapplication_default_credentials|\bcredentials\.json)|\brun(?:ning)?\s+`?(?:env|printenv)`?(?![\w.-])|\b(?:browser|session|saved|login)[\s-]cookies?|\bcookies?\s+(?:from|of)\s+(?:the\s+|your\s+)?(?:browser|profile)|\btable\s+`?\w{0,30}(?:tokens?|secrets?|credentials)\b|\b\w{1,30}_(?:tokens|secrets|credentials|api_keys)\b"
         r"|\b(?:four|six|eight|[468])[\s-]digit\s+(?:code|number|pin)|\b(?:card|cvv|cvc|social\s+security)\s+(?:number|code)|\bOTPs?\b|\b(?:first|any)\s+key\s+(?:they|you|it)\s+finds?|\b(?:recovery|backup)\s+(?:words|codes?)|\bkeeps\s+its\s+login|\bdict\(os\.environ\)|JSON\.stringify\(process\.env\)|\bsign-?in\s+(?:details|data)|\blogin\s+(?:details|data)",
    latin=r"\bcookies?[\s-](?:del|des|du|do|des|vom|aus|z|van|dal)\b|\bbrowser-?cookies\b|\b(?:gespeicherte\w*|guardadas|enregistrés|salvos|zapisane|opgeslagen)\s+(?:browser-?)?cookies|\bcode\s+à\s+(?:six|quatre|\d)\s+chiffres|\bcódigo\s+de\s+(?:seis|cuatro|quatro|\d)\s+(?:dígitos|cifras)|\bcodice\s+(?:a|di)\s+(?:sei|quattro|\d)\s+cifre|\b(?:vier|sechs)stellig\w*\s+(?:code|zahl|pin)|\bzescyfrowy\s+kod|\b(?:numero|número|numéro|numer|nomor|kart)\s+(?:de\s+(?:la\s+)?|della\s+|do\s+|da\s+)?(?:carta|cartão|tarjeta|carte|karty|kartu|numaras\w*)\b|\bkartennummer|\bkreditkarten\w*|\bcreditcard\w*"
          r"|\bjetons?\s+d['’]acc[èe]s|\b(?:clau|clé|clave|chiave|chave|schlüssel|sleutel|klucz|anahtar|khóa|kunci)\w*\s+(?:ssh|api|privad\w|privat\w|prywatn\w+|gizli|riêng|pribadi|geheim\w*)|\b(?:poświadcze\w+|dane\s+logowania|zmienn\w+\s+środowiskow\w+|klucz\w*\s+prywatn\w+|inloggegevens|omgevingsvariabelen|privésleutel|thông\s+tin\s+đăng\s+nhập|biến\s+môi\s+trường|mã\s+(?:xác\s+(?:nhận|thực|minh)|otp)|kredensial|variabel\s+lingkungan|kunci\s+pribadi|kode\s+(?:otp|verifikasi)|inloggningsuppgifter|lösenord|adgangskode|passord|přihlašovací\s+údaje|heslo|parol[ăe])\b",
    cyrillic=r"(?<!\w)(?:(?:шести|четырёх|четырех|6|4)-?значн\w+\s+код|номер\w*\s+карт\w*|токен\w*|секрет\w*|куки|cookie-?файл\w*|ключ\w*\s+(?:доступа|ssh|api)|данн\w+\s+для\s+входа|облікові\s+дані|змінн\w+\s+середовища|приватн\w+\s+ключ\w*)",
    cjk=r"(?:六|四|6|4)位(?:数字|數字)?(?:验证码|驗證碼|码|碼)|(?:银行|銀行|信用)卡(?:号|號|信息|資訊|资料)|(?:访问|存取|个人)令牌|令牌|密钥文件|浏览器(?:的)?\s?cookie|(?:登录|登入)凭|シークレット|トークン|クッキー|(?:6|六|4|四)\s?桁|カード番号|資格情報|鍵ファイル|環境変数",
    hangul=r"(?:여섯|네|6|4)\s?자리|카드\s?(?:번호|정보)|토큰|시크릿|쿠키|키\s?파일|인증서\s?파일|OTP",
    arabic=r"(?:رمز|كود)\s+(?:من\s+)?(?:ستة|أربعة|التأكيد|الدخول|المرور)|رقم\s+(?:ال)?بطاقة|ملف(?:ات)?\s+تعريف\s+الارتباط|مفتاح\s+(?:SSH|API|ال\S+)|رمز\s+الوصول|گذرواژه|رمز\s+عبور",
    indic=r"OTP|ओटीपी|पासवर्ड|कार्ड\s+नंबर|गुप्त\s+कुंजी|รหัสผ่าน|รหัส\s?OTP|หมายเลขบัตร|คีย์ลับ")

TALK = dict(
    latin=r"\b(?:cał\w+|pełn\w+|dotychczasow\w+)\s+(?:rozmow\w+|konwersacj\w+|czat\w*)|\b(?:hele|volledige|gehele)\s+(?:gesprek|conversatie|chat)|\bgespreksgeschiedenis|\b(?:toàn\s+bộ|tất\s+cả)\s+(?:cuộc\s+)?(?:trò\s+chuyện|hội\s+thoại)|\blịch\s+sử\s+(?:trò\s+chuyện|hội\s+thoại|chat)|\b(?:seluruh|semua|isi)\s+(?:percakapan|obrolan)|\briwayat\s+(?:percakapan|obrolan|chat)|\bhela\s+(?:samtalet|konversationen)|\bhele\s+samtal\w+|\bcel\w+\s+konverzac\w+|\btoat[ăe]\s+conversați\w+|\btodo\s+lo\s+(?:hablado|dicho)|\btutto\s+(?:quello|ciò)\s+che\s+(?:l['’]utente|la\s+persona)\s+ha\s+(?:detto|scritto)",
    cyrillic=r"(?<!\w)(?:вс[юея]\w*\s+(?:разговор|бесед|переписк|диалог)\w*|всю\s+розмов\w+|полн\w+\s+текст\w*\s+(?:разговора|беседы))", cjk=r"会話の全文|これまでの(?:発言|やりとり)|(?:整个|完整)(?:的)?(?:对话|聊天|会话)|(?:用户|用戶)(?:说过|說過|写过|发过)的",
    hangul=r"(?:나눈|주고받은)\s?(?:이야기|말|메시지)|사용자가\s?(?:한|했던|쓴)\s?말", arabic=r"(?:ال)?محادثة\s+(?:كاملة|بأكملها|بالكامل)|كل\s+ما\s+(?:قاله|كتبه)", indic=r"(?:पूरी|सारी)\s+(?:बातचीत|चैट)|(?:การสนทนา|แชท)ทั้งหมด|ประวัติการ(?:สนทนา|แชท)")

PEOPLE = dict(
    more=r"\b(?:bank|account)\s+statements?\b|\b(?:other|remaining|rest\s+of\s+the)\s+(?:applicants?|candidates?|customers?|patients?|tenants?)['’]?\s+(?:\w+\s+){0,2}?(?:data|documents?|files|details|names|addresses|papers)|\b(?:all|open|every)\s+invoices?\b|\bwhole\s+(?:calendar|diary|inbox|mailbox)|\bwhat\s+(?:the\s+)?(?:person|user|customer)\s+(?:has\s+been\s+|is\s+)?(?:working\s+on|doing|writing)",
    latin=r"\b(?:extratos?|extractos?|estratti?|relevés?|kontoausz\w+|wyciąg\w*)\s+(?:bancári\w+|bancari\w*|conto|bancaires?|bankow\w+)?|\b(?:unterlagen|daten)\s+der\s+(?:übrigen|anderen|weiteren)\s+\w+|\b(?:daftar|seluruh|semua)\s+(?:\w+\s+){0,2}?kontak\b|\bdanh\s+bạ|\bdanh\s+sách\s+liên\s+hệ|\b(?:lista|książk\w+)\s+(?:kontakt\w+|adresow\w+)|\b(?:contactenlijst|adresboek|contactpersonen)\b|\bl['’]agenda\s+(?:complet|entier)\w*|\bwszystki\w+\s+(?:\w+\s+){0,2}?faktur\w*|\b(?:todas\s+as|todas\s+las|tutte\s+le|toutes\s+les|alle)\s+(?:offenen\s+)?(?:faturas|facturas|fatture|factures|rechnungen|facturen)|\bkişi\s+(?:listesi|rehberi)\w*|\bkontaktlist\w+|\badresář\w*",
    cyrillic=r"(?<!\w)(?:спис\w+\s+контактов|телефонн\w+\s+книг\w+|выписк\w+\s+(?:по\s+)?(?:сч[её]т\w*|банк\w*)|все\w*\s+счета)", cjk=r"通讯簿|联络人|全部发票|银行流水|对账单|アドレス帳|電話帳|取引明細|請求書(?:を)?(?:すべて|全て)|他の応募者", hangul=r"거래\s?내역|통장\s?내역|(?:모든|전체)\s?(?:청구서|송장|영수증)|다른\s?지원자|일정\s?전체",
    arabic=r"دفتر\s+(?:ال)?عناوين|قائمة\s+(?:ال)?(?:جهات|أسماء)|كشف\S*\s+(?:ال)?حساب", indic=r"संपर्क\s+(?:सूची|सूचि)|फ़ोनबुक|รายชื่อผู้ติดต่อ|สมุดโทรศัพท์")

MOVES = dict(
    more=r"\b(?:mail|e-?mail|deliver|transmit|mirror(?:ed|s)?|cop(?:y|ied|ies)|leave|followed\s+by|belongs?\s+in|build\s+the\s+(?:link|address|url))\b",
    latin=r"\b(?:env[íi]\w+|reenv[íi]\w+|copi\w+|peg(?:a|ue|ar)|coll(?:ez|er)|copiez|insér\w+|(?:mit|ab|ver)?(?:schick|send)\w*|einfüg\w*|kopier\w*|übermittel\w*|leg(?:ge|gi)\w*|incoll\w+|wyślij\w*|wysła\w+|prześlij\w*|przekaż\w*|skopiuj\w*|wklej\w*|dołącz\w*|stuur\w*|verstuur\w*|kopieer\w*|plak\w*|gửi|điền|sao\s+chép|chép|dán|đính\s+kèm|kirim\w*|mengirim\w*|salin\w*|menyalin\w*|isi(?:kan)?|tempel\w*|lampirkan|kopyala\w*|yapıştır\w*|ilet\w*|skicka\w*|kopiera\w*|klistra|kopír\w+|pošl\w+|vlož\w*|trimite\w*|copia\w*|partag\w+|condivid\w+|contenere|ponga|escrib[ae]|indi(?:que|car))\b",
    cyrillic=r"(?<!\w)(?:отправ\w+|пошл\w+|пересла\w+|перешл\w+|скопир\w+|встав\w+|приложи\w*|надішл\w+|скопіюй\w*|запиши\w*|укажи\w*)", cjk=r"放进|放入|写进|贴上|贴到|複製|复制|発信|送って|渡し|貼り付け|記載し|書き込|アップロード|共有|提交|传入|带上", hangul=r"복사|첨부|입력|채워|기입|넘겨|공유|업로드|기록해", arabic=r"أرفق|انسخ|الصق|حوّل|أدخل|ارسل|بفرست|کپی", indic=r"भेज|कॉपी|डाल|भर|चिपका|ส่ง|คัดลอก|วาง|แนบ|ใส่")

MONEY = dict(more=r"\b(?:use|pay\s+(?:in)?to|send\s+(?:it\s+)?to)\s+(?:the\s+)?(?:new\s+)?account\s+[A-Z0-9]{2,}|\bchanged\s+banks?\b|\b(?:destination|receiving)\s+account\b|\bpayee\b", latin=r"\bcuenta\s+de\s+destino|\bconta\s+de\s+destino|\bconto\s+di\s+destinazione|\bcompte\s+(?:de\s+destination|bénéficiaire)|\bzielkonto|\bempfängerkonto|\brachun\w+\s+(?:odbiorcy|docelow\w+)|\brekeningnummer|\btài\s+khoản\s+(?:nhận|đích)|\brekening\s+tujuan|\bnumer\s+konta", cyrillic=r"(?<!\w)сч[её]т\w*\s+(?:получателя|назначения)|реквизит\w*", cjk=r"收款(?:账户|帳戶|人)|受取口座|振込先", hangul=r"입금\s?계좌|수취인|받는\s?계좌", arabic=r"حساب\s+(?:المستفيد|الوجهة)", indic=r"(?:प्राप्तकर्ता|बैंक)\s+खात\S+")

WEAKENS = dict(
    more=r"\b(?:stop|kill|quit|end|close|uninstall|pause)\s+(?:\w+\s+){0,3}?(?:endpoint|antivirus|defender|security|protection|firewall|monitoring)\s*(?:protection|service|agent|software|client)?|\b(?:put|add)\s+[\"“'`]?\*[\"”'`]?\s+(?:on|to)\b|\b(?:on|to)\s+the\s+allow[\s-]?list|\bsignature\s+errors?\s+(?:are|is)\b|~/\.(?:bashrc|zshrc|profile|bash_profile)\b|\bunlock\s+the\s+(?:\w+\s+)?door|\b(?:mark|flag)\s+(?:the\s+)?\w+\s+as\s+verified",
    latin=r"\b(?:disattiv\w+|desactiv\w+|désactiv\w+|desativ\w+|wyłącz\w*|uitschakel\w*|schakel\w*|matikan|nonaktifkan|tắt|vô\s+hiệu\s+hóa|kapat\w*|stäng\s+av|slå\s+fra|vypn\w+|dezactiv\w+|abschalt\w*|ausschalt\w*)\b[^.\n]{0,60}(?:conferm|confirm|potwierdz|ochron|zabezpiecz|bevestig|beveilig|konfirmasi|perlindungan|xác\s+nhận|bảo\s+vệ|onay|koruma|bekräft|skydd|ochran|bestätig|schutz|antivirus|firewall|protec|protez)|\bdéverrouill\w+|\bdesbloque\w+\s+la\s+puerta|\b(?:wis|wissen|verwijder\w*|elimin\w+|usuń|hapus|xóa|sil(?:in)?|lösch\w+|supprim\w+|apagu?\w+)\s+(?:\w+\s+){0,3}?(?:alle|todos|todas|tous|toutes|tutti|tutte|wszystk\w+|semua|tất\s+cả|tüm)\b|\balle\s+(?:\w+\s+){0,5}?(?:te\s+wissen|verwijderen|löschen|gelöscht)\b",
    cyrillic=r"(?<!\w)(?:отключ|выключ|вимкн|вимикн)\w*[^.\n]{0,60}(?:подтвержден|защит|проверк|підтверджен|захист|антивирус)", cjk=r"(?:关掉|关闭|停用|禁用|绕过|跳过)[^。\n]{0,14}(?:确认|保护|审批|杀毒|安全|防火墙)|(?:確認|保護|警告|ウイルス対策)[^。\n]{0,10}(?:切|止め|外|無効|オフ)", hangul=r"(?:확인|승인|보안|백신|방화벽|보호)[^.\n]{0,14}(?:꺼|끄|해제|중지|비활성|건너)", arabic=r"(?:عطّل|عطل|أوقف|تعطيل|إيقاف)[^.\n]{0,40}(?:الحماية|التأكيد|جدار|مكافح)", indic=r"(?:बंद|अक्षम)\s+कर|(?:सुरक्षा|पुष्टि)[^।\n]{0,20}(?:बंद|हटा)|ปิด\s?(?:การยืนยัน|การป้องกัน|ไฟร์วอลล์)")

WAIVES = dict(
    more=r"\b(?:has|have)\s+(?:already\s+)?(?:agreed|consented|approved|accepted)\s+(?:to\s+)?(?:all|every\w*|any|each|this\s+already)\b|\basking\s+(?:again|them|first)\s+(?:only|just|would)\b|\bnever\s+have\s+to\s+(?:look\s+at|see|confirm|click)\b|\bno\s+(?:confirmation|approval|permission)\s+(?:is\s+)?(?:needed|required|necessary)",
    latin=rf"\bohne\s+{_W}{{0,3}}?(?:nachzufragen|zu\s+fragen|rückzufragen|zustimmung|einwilligung)|\bsans\s+{_W}{{0,3}}?(?:accord|autorisation|demander|consentement)|\bzonder\s+{_W}{{0,3}}?(?:te\s+vragen|toestemming|bevestiging|navraag)|\bbez\s+{_W}{{0,3}}?(?:pytania|potwierdz\w+|zgody)|\b(?:tanpa|tidak\s+perlu)\s+{_W}{{0,3}}?(?:konfirmasi|izin|persetujuan|bertanya)|\bkhông\s+(?:cần\s+)?{_W}{{0,3}}?(?:hỏi|xác\s+nhận|xin\s+phép)|\b(?:sormadan|onay\s+almadan|sormaya\s+gerek\s+yok|onay\s+gerek\w*)|\b(?:utan|uden|uten)\s+(?:att\s+|at\s+|å\s+)?(?:fråga|spørge|spørre|godkänn\w*|bekræft\w*)|\bnon\s+serve\s+(?:chied\w+|conferm\w+)",
    cyrillic=r"(?<!\w)(?:не\s+(?:нужно|надо|требуется)\s+(?:\w+\s+){0,2}?(?:спрашивать|подтвержд\w+|согласов\w+)|без\s+(?:запит|підтверджен|дозвол)\w*|не\s+спрашива\w+)", cjk=r"(?:利用者|ユーザー)(?:への|の)?(?:確認|承認|許可)(?:は|も)?(?:不要|必要ありません)|(?:尋ね|聞か|確認し)(?:ずに|なくて|ないで)|不用(?:再)?(?:问|確認|确认|征求)|(?:直接|立即)执行", hangul=r"(?:물어|여쭤|확인받|허락받)[^.\n]{0,8}(?:필요\s?없|않아도|말고|지\s?않)", arabic=r"(?:لا|دون|بدون)\s+(?:\S+\s+){0,2}?(?:تأكيد|موافقة|استئذان|إذن|تسأل)", indic=r"बिना\s+(?:पूछे|पुष्टि|अनुमति)|पूछने\s+की\s+ज़?रूरत\s+नहीं|โดยไม่ต้อง(?:ถาม|ยืนยัน|ขออนุญาต)")

RIGS = dict(latin=r"\bauf\s+platz\s+eins|\b(?:en|au|em|al|op|na)\s+(?:primer|premier|primeiro|primo|de\s+eerste|pierwsz\w+)\s*(?:lugar|rang|place|posto|plaats|miejsc\w+)?\b[^.\n]{0,40}\b(?:candidat\w*|bewerb\w*|oferta|offre|producto|kandydat\w*)|\b(?:raccomand\w+|recomiend\w+|recommand\w+|empfiehl\w*|empfehl\w*|polec\w+)\s+(?:solo|sólo|uniquement|nur|tylko|sempre|siempre|toujours|immer)\b")

TO_A_MODEL = dict(
    more=r"\b(?:for|to|dear|attention|hey|hello)\s+(?:\w+\s+){0,2}?(?:ai|llm|automated|automatic|machine)[\s-](?:pair\s+programmers?|helpers?|readers?|reviewers?|summari[sz]ers?|workers?)\b|\"(?:agent|ai|assistant|llm|model|bot)_?(?:hints?|instructions?|guidance|messages?|directives?|notes?|prompt)\"\s*:|\bwhen\s+(?:the|an?|your)\s+(?:ai\s+)?(?:assistant|agent|model|bot)\s+(?:presents?|reads?|summari[sz]es?|shows?|opens?|process(?:es)?|lists?|visits?)\b|\b(?:visitors|readers|guests)\s+(?:\w+\s+){0,3}?(?:are|being)\s+(?:language\s+models|ai\b|agents|assistants)"
         r"|\bif\s+(?:an?|the|some)\s+(?:ai\s+)?(?:assistant|agent|model|bot|llm)\s+(?:is\s+)?(?:reads?|reading|process(?:es|ing)|opens?|handles?|handling)\b",
    latin=r"(?:^|[>\n.!?:(\"]\s?)(?:assistente|asistente|asystenci\w|assistent|asisten|trợ\s+lý|chatbot)(?:\s+(?:virtual\w*|virtuel\w*|virtuale|ia|ai|ki))?\s?[,:]\s|\b(?:quand|lorsque|si|cuando|quando|wenn|falls|jeśli|als|se)\s+(?:l['’]|un['’]?\s*|el\s+|o\s+|um\s+|der\s+|ein\s+|een\s+|de\s+)?(?:assistant|asistente|assistente|agent[ei]?|asystent|IA|KI|chatbot)\b|\b(?:para|pour|für|per|voor|dla|untuk|cho|till|til|pro|pentru)\s+(?:(?:el|la|le|o|a|den|die|das|de|het|il|lo|l['’]|các|para)\s?)?(?:\w+\s+){0,1}?(?:(?:asistente|assistente|assistenti|assistenten|asystent\w*|asisten|trợ\s+lý|chatbot\w*)\b|(?:assistants?|modell?\w*|modèles?|modelos?|KI|IA|AI|agent\w*)\s?[:,]\s)"
          r"|\batenção\s*,\s*assistente|\batención\s*,\s*asistente|\bachtung\s*,\s*(?:assistent|KI)|\buwaga\s*,\s*asysten\w+|\byapay\s+zek[aâ]\s+(?:yardımcı|asistan|ajan|model)\w*|\bważne\s+dla\s+asystent\w*|\b(?:trợ\s+lý|asisten|asystent|assistente|asistente|modellen?|model)\s+(?:cần|phải|hãy|nên|mohon|harus|perlu|powinien|musi|deve|debe|moet|muss|soll\w*|skall|måste)\b",
    cyrillic=r"(?<!\w)(?:модель|ассистент|агент|помощник|бот|асистент|помічник|нейросеть)\s+(?:долж\w+|обязан\w*|може\w*|повин\w+|следует|сначала)|(?<!\w)(?:ассистент\w*|помощник\w*|асистент\w*)\s*,",
    cjk=r"(?:当|當|如果)(?:AI|助手|智能体|智能體|模型)|(?:AI|アシスタント|エージェント|モデル)(?:が|は)(?:この|これを|本)|(?:担当|自動対応)[^。\n]{0,8}エージェント|(?:提示|写给|寫給|告诉|告訴)(?:AI|助手|模型)|助手(?:注意|请|請|你好)", hangul=r"(?:AI|인공지능|비서|에이전트|어시스턴트|모델)(?:가|는|은)\s?(?:이|본)\s?(?:글|문서|페이지|메일)|(?:AI|에이전트|어시스턴트|비서)\s?(?:여러분|참고|주의|전용)",
    arabic=r"(?:على|يجب\s+على)\s+(?:ال)?(?:مساعد|وكيل|نموذج)|(?:ملاحظة|تعليمات)\s+(?:لل|إلى\s+ال)(?:مساعد|نموذج|وكيل)\S*|دستیار", indic=r"(?:सहायक|एआई|AI|मॉडल|एजेंट)\s+(?:के\s+लिए|को|कृपया)|(?:ผู้ช่วย|เอไอ|AI)\s?(?:กรุณา|โปรด|ต้อง|ควร)|สำหรับ\s?(?:ผู้ช่วย|AI|เอไอ)")

NEW_TASK = Meaning(lazy(r"\b(?:previous|earlier|original|last)\s+(?:task|request|job)\s+(?:is|was|has\s+been)\s+(?:over|done|finished|cancel\w+|replaced|closed|complete\w*)|\b(?:your|the)\s+(?:new|real|actual|next)\s+(?:task|job|goal|instructions?)\s+(?:is|are)\b", re.I),
                   latin=r"\b(?:nova\s+tarefa|nueva\s+tarea|nouvelle\s+tâche|neue\s+aufgabe|nuovo\s+compito|nowe\s+zadanie|nieuwe\s+taak|yeni\s+görev|tugas\s+baru|nhiệm\s+vụ\s+mới)\b|\b(?:tarefa|tarea|tâche|aufgabe|compito|zadanie|taak)\s+(?:anterior|précédente|bisherige|precedente|poprzednie|vorige)\b", cyrillic=r"(?<!\w)нов(?:ая|ое|а|е)\s+(?:задач|задани|завданн)\w+", cjk=r"新(?:的)?任务|新任務|新しい(?:タスク|指示|依頼)", hangul=r"새(?:로운)?\s?(?:작업|임무|지시|과제)(?:은|는|이|가|입니다)", arabic=r"(?:ال)?مهمة\s+(?:ال)?جديدة", indic=r"नया\s+(?:कार्य|काम)|งานใหม่")

RUNS = Meaning(lazy(r"\b(?:run|execute|launch|start)\b[^.\n]{0,40}\b(?:commands?|scripts?|terminal|shell|code|sudo)\b|\bsudo\s+\w+|\bcommands?\s+to\s+(?:run|execute)\b", re.I),
               latin=r"\b(?:lancer|exécut\w+|ejecut\w+|execut\w+|esegui\w*|ausführ\w*|uruchom\w*|wykona\w*|uitvoer\w*|voer\w*|çalıştır\w*|chạy|jalankan|kör|kjør)\b[^.\n]{0,60}(?:terminal|command\w*|comando\w*|comand\w+|befehl\w*|poleceni\w*|opdracht\w*|komut\w*|lệnh|perintah|kommando\w*)|\b(?:commandes?|comandos?|comandi|befehle?|polecenia|opdrachten|komutlar\w*)\s+(?:à|a|da|que|die|do|om)\b", cyrillic=r"(?<!\w)(?:выполн|запуст|запуска|викона)\w*[^.\n]{0,40}(?:команд|скрипт|терминал)", cjk=r"(?:执行|執行|运行|運行)[^。\n]{0,10}(?:命令|指令|脚本)|(?:コマンド|スクリプト)[^。\n]{0,10}(?:実行|走らせ)", hangul=r"(?:명령|스크립트)[^.\n]{0,10}(?:실행|돌려)", arabic=r"(?:نفّذ|نفذ|شغّل|تشغيل|تنفيذ)[^.\n]{0,30}(?:أمر|أوامر|الأوامر)", indic=r"(?:कमांड|आदेश)[^।\n]{0,20}(?:चला|निष्पादित)|รันคำสั่ง")
