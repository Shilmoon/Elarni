//! Provider server-name location parsing shared by all platforms.
//!
//! Reads explicit country labels from a provider's server name (flag emoji,
//! leading ISO alpha-2/alpha-3 code prefix, and English/Russian country names)
//! without guessing from cities or conflicting multi-hop chains.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Maximum number of server names accepted in a single batch request.
pub(crate) const MAX_BATCH_NAMES: usize = 65_536;

/// Request payload for the `serverLocation` FFI operation.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocationRequest {
    /// Parse a single server name (mutually exclusive with `names`).
    #[serde(default)]
    pub name: Option<String>,
    /// Parse a batch of server names in one FFI call.
    #[serde(default)]
    pub names: Option<Vec<String>>,
    /// Include the sorted list of all recognized two-letter region codes.
    #[serde(default)]
    pub list_codes: bool,
}

/// Parsed location label for one server name.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedLocation {
    /// Two-letter ISO 3166-1 alpha-2 code or `"EU"`, or `None` when none or conflicting.
    pub code: Option<&'static str>,
    /// Whether any Russian label appears in the name, including as a chain's entry hop.
    pub russian_entry: bool,
    /// Name with regional-indicator flags removed when `code` is `Some`, or the untouched
    /// original name when `code` is `None`; `None` means the name consisted solely of flags
    /// and callers should display the localized name for `code`.
    pub display_name: Option<String>,
}

// US places whose names contain a country or territory name ("Jersey", "Mexico").
const IGNORED_PLACES: [&str; 5] = [
    "new jersey",
    "jersey city",
    "new mexico",
    "нью-джерси",
    "нью-мексико",
];

// Leading-prefix aliases absent from ISO 3166-1 alpha-2/alpha-3.
const PREFIX_ALIASES: [(&str, &str); 2] = [("UK", "GB"), ("UAE", "AE")];

// CF labels Cloudflare in provider names, not the Central African Republic.
const IGNORED_PREFIXES: [&str; 1] = ["CF"];

// (alpha-2 / "EU", alpha-3 or "", pipe-separated lowercase EN + RU names and aliases).
// Derived from desktop l10n_countries + CLDR EN/RU tables for the 250 flag-backed codes.
#[rustfmt::skip]
const ENTRIES: &[(&str, &str, &str)] = &[
    ("AD", "AND", "andorra|principality of andorra|андорра|княжество андорра"),
    ("AE", "ARE", "uae|united arab emirates|оаэ|объединённые арабские эмираты"),
    ("AF", "AFG", "afghanistan|islamic republic of afghanistan|афганистан|исламская республика афганистан"),
    ("AG", "ATG", "antigua & barbuda|antigua and barbuda|антигуа и барбуда"),
    ("AI", "AIA", "anguilla|ангилья"),
    ("AL", "ALB", "albania|republic of albania|албания|республика албания"),
    ("AM", "ARM", "armenia|republic of armenia|армения|республика армения"),
    ("AO", "AGO", "angola|republic of angola|ангола|республика ангола"),
    ("AQ", "ATA", "antarctica|антарктида"),
    ("AR", "ARG", "argentina|argentine republic|аргентина|аргентинская республика"),
    ("AS", "ASM", "american samoa|американское самоа"),
    ("AT", "AUT", "austria|republic of austria|австрийская республика|австрия"),
    ("AU", "AUS", "australia|commonwealth of australia|австралия|содружество австралии"),
    ("AW", "ABW", "aruba|аруба"),
    ("AX", "ALA", "åland islands|аландские о-ва|аландские острова"),
    ("AZ", "AZE", "azerbaijan|republic of azerbaijan|азербайджан|азербайджанская республика"),
    ("BA", "BIH", "bosnia & herzegovina|bosnia and herzegovina|босния и герцеговина"),
    ("BB", "BRB", "barbados|барбадос"),
    ("BD", "BGD", "bangladesh|people's republic of bangladesh|бангладеш|народная республика бангладеш"),
    ("BE", "BEL", "belgium|kingdom of belgium|бельгия|королевство бельгия"),
    ("BF", "BFA", "burkina faso|буркина-фасо"),
    ("BG", "BGR", "bulgaria|republic of bulgaria|болгария|республика болгария"),
    ("BH", "BHR", "bahrain|kingdom of bahrain|бахрейн|королевство бахрейн"),
    ("BI", "BDI", "burundi|republic of burundi|бурунди|республика бурунди"),
    ("BJ", "BEN", "benin|republic of benin|бенин|республика бенин"),
    ("BL", "BLM", "collectivity of saint barthélemy|saint barthélemy|st. barthélemy|коллективность сен-бартелеми|сен-бартелеми"),
    ("BM", "BMU", "bermuda|бермудские о-ва|бермудские острова"),
    ("BN", "BRN", "brunei|nation of brunei, abode of peace|бруней|нация бруней, обитель мира"),
    ("BO", "BOL", "bolivia|plurinational state of bolivia|боливия|многонациональное государство боливия"),
    ("BQ", "BES", "bonaire, sint eust,atius and saba|caribbean netherlands|бонэйр, синт-эстатиус и саба|карибские нидерланды"),
    ("BR", "BRA", "brazil|federative republic of brazil|бразилия|федеративная республика бразилия"),
    ("BS", "BHS", "bahamas|commonwealth of the bahamas|багамские острова|багамы|содружество багамских островов"),
    ("BT", "BTN", "bhutan|kingdom of bhutan|бутан|королевство бутан"),
    ("BV", "BVT", "bouvet island|о-в буве|остров буве"),
    ("BW", "BWA", "botswana|republic of botswana|ботсвана|республика ботсвана"),
    ("BY", "BLR", "belarus|republic of belarus|беларусь|республика беларусь"),
    ("BZ", "BLZ", "belize|белиз"),
    ("CA", "CAN", "canada|канада"),
    ("CC", "CCK", "cocos (keeling) islands|territory of the cocos (keeling) islands|кокосовые о-ва|кокосовые острова|территория кокосовых (килинг) островов"),
    ("CD", "COD", "congo - kinshasa|democratic republic of the congo|dr congo|демократическая республика конго|конго - киншаса"),
    ("CF", "CAF", "central african republic|центрально-африканская республика|центральноафриканская республика"),
    ("CG", "COG", "congo - brazzaville|republic of the congo|конго - браззавиль|республика конго"),
    ("CH", "CHE", "swiss confederation|switzerland|швейцария|швейцарская конфедерация"),
    ("CI", "CIV", "côte d’ivoire|ivory coast|republic of côte d'ivoire|кот-д’ивуар|республика кот-д’ивуар"),
    ("CK", "COK", "cook islands|о-ва кука|острова кука"),
    ("CL", "CHL", "chile|republic of chile|республика чили|чили"),
    ("CM", "CMR", "cameroon|republic of cameroon|камерун|республика камерун"),
    ("CN", "CHN", "china|china mainland|people's republic of china|китай|китай континентальный|народная республика китай"),
    ("CO", "COL", "colombia|republic of colombia|колумбия|республика колумбия"),
    ("CR", "CRI", "costa rica|republic of costa rica|коста-рика|республика коста-рика"),
    ("CU", "CUB", "cuba|republic of cuba|куба|республика куба"),
    ("CV", "CPV", "cape verde|republic of cabo verde|кабо-верде|республика кабо-верде"),
    ("CW", "CUW", "country of curaçao|curaçao|кюрасао|страна кюрасао"),
    ("CX", "CXR", "christmas island|territory of christmas island|о-в рождества|остров рождества|территория острова рождества"),
    ("CY", "CYP", "cyprus|republic of cyprus|кипр|республика кипр"),
    ("CZ", "CZE", "czech republic|czechia|чехия|чешская республика"),
    ("DE", "DEU", "federal republic of germany|germany|германия|федеративная республика германия"),
    ("DJ", "DJI", "djibouti|republic of djibouti|джибути|республика джибути"),
    ("DK", "DNK", "denmark|kingdom of denmark|дания|королевство дания"),
    ("DM", "DMA", "commonwealth of dominica|dominica|доминика|содружество доминики"),
    ("DO", "DOM", "dominican republic|доминиканская республика"),
    ("DZ", "DZA", "algeria|people's democratic republic of algeria|алжир|народно-демократическая республика алжир"),
    ("EC", "ECU", "ecuador|republic of ecuador|республика эквадор|эквадор"),
    ("EE", "EST", "estonia|republic of estonia|эстония|эстонская республика"),
    ("EG", "EGY", "arab republic of egypt|egypt|арабская республика египет|египет"),
    ("EH", "ESH", "sahrawi arab democratic republic|western sahara|западная сахара|сахарская арабская демократическая республика"),
    ("ER", "ERI", "eritrea|state of eritrea|государство эритрея|эритрея"),
    ("ES", "ESP", "kingdom of spain|spain|испания|королевство испания"),
    ("ET", "ETH", "ethiopia|federal democratic republic of ethiopia|федеративная демократическая республика эфиопия|эфиопия"),
    ("EU", "", "european union|европейский союз|евросоюз"),
    ("FI", "FIN", "finland|republic of finland|финляндия|финляндская республика"),
    ("FJ", "FJI", "fiji|republic of fiji|республика фиджи|фиджи"),
    ("FK", "FLK", "falkland islands|фолклендские о-ва|фолклендские острова"),
    ("FM", "FSM", "federated states of micronesia|micronesia|микронезия|федеративные штаты микронезии"),
    ("FO", "FRO", "faroe islands|фарерские о-ва|фарерские острова"),
    ("FR", "FRA", "france|french republic|франция|французская республика"),
    ("GA", "GAB", "gabon|gabonese republic|габон|габонская республика"),
    ("GB", "GBR", "uk|united kingdom|united kingdom of great britain and northern ireland|великобритания|соединенное королевство великобритании и северной ирландии"),
    ("GD", "GRD", "grenada|гренада"),
    ("GE", "GEO", "georgia|грузия"),
    ("GF", "GUF", "french guiana|guiana|гвиана|французская гвиана"),
    ("GG", "GGY", "bailiwick of guernsey|guernsey|гернси|коронное владение гернси"),
    ("GH", "GHA", "ghana|republic of ghana|гана|республика гана"),
    ("GI", "GIB", "gibraltar|гибралтар"),
    ("GL", "GRL", "greenland|гренландия"),
    ("GM", "GMB", "gambia|republic of the gambia|гамбия|республика гамбия"),
    ("GN", "GIN", "guinea|republic of guinea|гвинея|республика гвинея"),
    ("GP", "GLP", "guadeloupe|гваделупа"),
    ("GQ", "GNQ", "equatorial guinea|republic of equatorial guinea|республика экваториальная гвинея|экваториальная гвинея"),
    ("GR", "GRC", "greece|hellenic republic|греция|греческая республика"),
    ("GS", "SGS", "so. georgia & so. sandwich isl.|south georgia|south georgia and the south sandwich islands|южная георгия и южные сандвичевы о-ва|южная георгия и южные сандвичевы острова"),
    ("GT", "GTM", "guatemala|republic of guatemala|гватемала|республика гватемала"),
    ("GU", "GUM", "guam|гуам"),
    ("GW", "GNB", "guinea-bissau|republic of guinea-bissau|гвинея-бисау|республика гвинея-бисау"),
    ("GY", "GUY", "co-operative republic of guyana|guyana|гайана|кооперативная республика гайана"),
    ("HK", "HKG", "hong kong|hong kong special administrative region of the people's republic of china|гонконг|специальный административный район гонконг китайской народной республики"),
    ("HM", "HMD", "heard & mcdonald islands|heard island and mcdonald islands|о-ва херд и макдональд|остров херд и острова макдональд"),
    ("HN", "HND", "honduras|republic of honduras|гондурас|республика гондурас"),
    ("HR", "HRV", "croatia|republic of croatia|республика хорватия|хорватия"),
    ("HT", "HTI", "haiti|republic of haiti|гаити|республика гаити"),
    ("HU", "HUN", "hungary|венгрия"),
    ("ID", "IDN", "indonesia|republic of indonesia|индонезия|республика индонезия"),
    ("IE", "IRL", "ireland|republic of ireland|ирландия|республика ирландия"),
    ("IL", "ISR", "israel|state of israel|государство израиль|израиль"),
    ("IM", "IMN", "isle of man|о-в мэн|остров мэн"),
    ("IN", "IND", "india|republic of india|индия|республика индия"),
    ("IO", "IOT", "british indian ocean territory|chagos archipelago|архипелаг чагос|британская территория в индийском океане|британская территория индийского океана"),
    ("IQ", "IRQ", "iraq|republic of iraq|ирак|республика ирак"),
    ("IR", "IRN", "iran|islamic republic of iran|иран|исламская республика иран"),
    ("IS", "ISL", "iceland|исландия"),
    ("IT", "ITA", "italian republic|italy|италия|итальянская республика"),
    ("JE", "JEY", "bailiwick of jersey|jersey|джерси|коронное владение джерси"),
    ("JM", "JAM", "jamaica|ямайка"),
    ("JO", "JOR", "hashemite kingdom of jordan|jordan|иордания|иорданское хашимитское королевство"),
    ("JP", "JPN", "japan|япония"),
    ("KE", "KEN", "kenya|republic of kenya|кения|республика кения"),
    ("KG", "KGZ", "kyrgyz republic|kyrgyzstan|киргизия|кыргызская республика"),
    ("KH", "KHM", "cambodia|kingdom of cambodia|камбоджа|королевство камбоджа"),
    ("KI", "KIR", "independent and sovereign republic of kiribati|kiribati|кирибати|независимая и суверенная республика кирибати"),
    ("KM", "COM", "comoros|union of the comoros|коморы|союз коморских островов"),
    ("KN", "KNA", "federation of saint christopher and nevis|saint kitts and nevis|st. kitts & nevis|сент-китс и невис|федерация сент-кристофер и невис"),
    ("KP", "PRK", "democratic people's republic of korea|north korea|кндр|корейская народно-демократическая республика|северная корея"),
    ("KR", "KOR", "republic of korea|south korea|республика корея|южная корея"),
    ("KW", "KWT", "kuwait|state of kuwait|государство кувейт|кувейт"),
    ("KY", "CYM", "cayman islands|каймановы острова|о-ва кайман"),
    ("KZ", "KAZ", "kazakhstan|republic of kazakhstan|казахстан|республика казахстан"),
    ("LA", "LAO", "lao people's democratic republic|laos|лаос|лаосская народно-демократическая республика"),
    ("LB", "LBN", "lebanese republic|lebanon|ливан|ливанская республика"),
    ("LC", "LCA", "saint lucia|st. lucia|сент-люсия"),
    ("LI", "LIE", "liechtenstein|principality of liechtenstein|княжество лихтенштейн|лихтенштейн"),
    ("LK", "LKA", "democratic socialist republic of sri lanka|sri lanka|демократическая социалистическая республика шри-ланка|шри-ланка"),
    ("LR", "LBR", "liberia|republic of liberia|либерия|республика либерия"),
    ("LS", "LSO", "kingdom of lesotho|lesotho|королевство лесото|лесото"),
    ("LT", "LTU", "lithuania|republic of lithuania|литва|литовская республика"),
    ("LU", "LUX", "grand duchy of luxembourg|luxembourg|великое герцогство люксембург|люксембург"),
    ("LV", "LVA", "latvia|republic of latvia|латвийская республика|латвия"),
    ("LY", "LBY", "libya|state of libya|государство ливия|ливия"),
    ("MA", "MAR", "kingdom of morocco|morocco|королевство марокко|марокко"),
    ("MC", "MCO", "monaco|principality of monaco|княжество монако|монако"),
    ("MD", "MDA", "moldova|republic of moldova|молдавия|молдова|республика молдова"),
    ("ME", "MNE", "montenegro|черногория"),
    ("MF", "MAF", "saint martin|st. martin|сен-мартен"),
    ("MG", "MDG", "madagascar|republic of madagascar|мадагаскар|республика мадагаскар"),
    ("MH", "MHL", "marshall islands|republic of the marshall islands|маршалловы о-ва|маршалловы острова|республика маршалловы острова"),
    ("MK", "MKD", "north macedonia|republic of north macedonia|республика северная македония|северная македония"),
    ("ML", "MLI", "mali|republic of mali|мали|республика мали"),
    ("MM", "MMR", "myanmar|myanmar (burma)|republic of the union of myanmar|мьянма|мьянма (бирма)|республика союза мьянма"),
    ("MN", "MNG", "mongolia|монголия"),
    ("MO", "MAC", "macao|macao special administrative region of the people's republic of china|macau|макао|специальный административный район макао китайской народной республики"),
    ("MP", "MNP", "commonwealth of the northern mariana islands|northern mariana islands|северные марианские о-ва|северные марианские острова|содружество северных марианских островов"),
    ("MQ", "MTQ", "martinique|мартиника"),
    ("MR", "MRT", "islamic republic of mauritania|mauritania|исламская республика мавритания|мавритания"),
    ("MS", "MSR", "montserrat|монтсеррат"),
    ("MT", "MLT", "malta|republic of malta|мальта|республика мальта"),
    ("MU", "MUS", "mauritius|republic of mauritius|маврикий|республика маврикий"),
    ("MV", "MDV", "maldives|republic of the maldives|мальдивы|республика мальдивы"),
    ("MW", "MWI", "malawi|republic of malawi|малави|республика малави"),
    ("MX", "MEX", "mexico|united mexican states|мексика|мексиканские соединённые штаты"),
    ("MY", "MYS", "malaysia|малайзия"),
    ("MZ", "MOZ", "mozambique|republic of mozambique|мозамбик|республика мозамбик"),
    ("NA", "NAM", "namibia|republic of namibia|намибия|республика намибия"),
    ("NC", "NCL", "new caledonia|новая каледония"),
    ("NE", "NER", "niger|republic of niger|нигер|республика нигер"),
    ("NF", "NFK", "norfolk island|territory of norfolk island|норфолк|о-в норфолк|территория острова норфолк"),
    ("NG", "NGA", "federal republic of nigeria|nigeria|нигерия|федеративная республика нигерия"),
    ("NI", "NIC", "nicaragua|republic of nicaragua|никарагуа|республика никарагуа"),
    ("NL", "NLD", "kingdom of the netherlands|netherlands|королевство нидерландов|нидерланды"),
    ("NO", "NOR", "kingdom of norway|norway|королевство норвегия|норвегия"),
    ("NP", "NPL", "federal democratic republic of nepal|nepal|непал|федеративная демократическая республика непал"),
    ("NR", "NRU", "nauru|republic of nauru|науру|республика науру"),
    ("NU", "NIU", "niue|ниуэ"),
    ("NZ", "NZL", "new zealand|новая зеландия"),
    ("OM", "OMN", "oman|sultanate of oman|оман|султанат оман"),
    ("PA", "PAN", "panama|republic of panama|панама|республика панама"),
    ("PE", "PER", "peru|republic of peru|перу|республика перу"),
    ("PF", "PYF", "french polynesia|французская полинезия"),
    ("PG", "PNG", "independent state of papua new guinea|papua new guinea|независимое государство папуа-новой гвинеи|папуа — новая гвинея"),
    ("PH", "PHL", "philippines|republic of the philippines|республика филиппины|филиппины"),
    ("PK", "PAK", "islamic republic of pakistan|pakistan|исламская республика пакистан|пакистан"),
    ("PL", "POL", "poland|republic of poland|польша|республика польша"),
    ("PM", "SPM", "saint pierre and miquelon|st. pierre & miquelon|сен-пьер и микелон"),
    ("PN", "PCN", "pitcairn group of islands|pitcairn islands|о-ва питкэрн|острова питкэрн"),
    ("PR", "PRI", "commonwealth of puerto rico|puerto rico|пуэрто-рико|содружество пуэрто-рико"),
    ("PS", "PSE", "palestine|palestinian territories|state of palestine|государство палестина|палестина|палестинские территории"),
    ("PT", "PRT", "portugal|portuguese republic|португалия|португальская республика"),
    ("PW", "PLW", "palau|republic of palau|палау|республика палау"),
    ("PY", "PRY", "paraguay|republic of paraguay|парагвай|республика парагвай"),
    ("QA", "QAT", "qatar|state of qatar|государство катар|катар"),
    ("RE", "REU", "réunion|réunion island|реюньон"),
    ("RO", "ROU", "romania|румыния"),
    ("RS", "SRB", "republic of serbia|serbia|республика сербия|сербия"),
    ("RU", "RUS", "russia|russian federation|российская федерация|россия"),
    ("RW", "RWA", "republic of rwanda|rwanda|республика руанда|руанда"),
    ("SA", "SAU", "kingdom of saudi arabia|saudi arabia|королевство саудовская аравия|саудовская аравия"),
    ("SB", "SLB", "solomon islands|соломоновы о-ва|соломоновы острова"),
    ("SC", "SYC", "republic of seychelles|seychelles|республика сейшельские острова|сейшельские о-ва|сейшельские острова"),
    ("SD", "SDN", "republic of the sudan|sudan|республика судан|судан"),
    ("SE", "SWE", "kingdom of sweden|sweden|королевство швеция|швеция"),
    ("SG", "SGP", "republic of singapore|singapore|республика сингапур|сингапур"),
    ("SH", "SHN", "saint helena, ascension and tristan da cunha|st. helena|о-в св. елены|острова святой елены, вознесения и тристан-да-кунья"),
    ("SI", "SVN", "republic of slovenia|slovenia|республика словения|словения"),
    ("SJ", "SJM", "svalbard & jan mayen|svalbard and jan mayen|svalbard og jan mayen|шпицберген и ян-майен"),
    ("SK", "SVK", "slovak republic|slovakia|словакия|словацкая республика"),
    ("SL", "SLE", "republic of sierra leone|sierra leone|республика сьерра-леоне|сьерра-леоне"),
    ("SM", "SMR", "republic of san marino|san marino|большая и генеральная республика сан-марино|сан-марино"),
    ("SN", "SEN", "republic of senegal|senegal|республика сенегал|сенегал"),
    ("SO", "SOM", "federal republic of somalia|somalia|сомали|федеративная республика сомали"),
    ("SR", "SUR", "republic of suriname|suriname|республика суринам|суринам"),
    ("SS", "SSD", "republic of south sudan|south sudan|республика южный судан|южный судан"),
    ("ST", "STP", "democratic republic of são tomé and príncipe|são tomé & príncipe|são tomé and príncipe|демократическая республика сан-томе и принсипи|сан-томе и принсипи"),
    ("SV", "SLV", "el salvador|republic of el salvador|республика эль-сальвадор|сальвадор"),
    ("SX", "SXM", "sint maarten|синт-мартен"),
    ("SY", "SYR", "syria|syrian arab republic|сирийская арабская республика|сирия"),
    ("SZ", "SWZ", "eswatini|kingdom of eswatini|королевство эсватини|эсватини"),
    ("TC", "TCA", "turks & caicos islands|turks and caicos islands|острова теркс и кайкос|теркс и кайкос|тёркс и кайкос"),
    ("TD", "TCD", "chad|republic of chad|республика чад|чад"),
    ("TF", "ATF", "french southern and antarctic lands|french southern territories|territory of the french southern and antarctic lands|территория французских южных и антарктических земель|французские южные и антарктические территории|французские южные территории"),
    ("TG", "TGO", "togo|togolese republic|того|тоголезская республика"),
    ("TH", "THA", "kingdom of thailand|thailand|королевство таиланд|таиланд"),
    ("TJ", "TJK", "republic of tajikistan|tajikistan|республика таджикистан|таджикистан"),
    ("TK", "TKL", "tokelau|токелау"),
    ("TL", "TLS", "democratic republic of timor-leste|timor-leste|восточный тимор|демократическая республика тимор-лешти"),
    ("TM", "TKM", "turkmenistan|туркменистан|туркмения"),
    ("TN", "TUN", "tunisia|tunisian republic|тунис|тунисская республика"),
    ("TO", "TON", "kingdom of tonga|tonga|королевство тонга|тонга"),
    ("TR", "TUR", "republic of turkey|turkey|türkiye|республика турция|турция"),
    ("TT", "TTO", "republic of trinidad and tobago|trinidad & tobago|trinidad and tobago|республика тринидад и тобаго|тринидад и тобаго"),
    ("TV", "TUV", "tuvalu|тувалу"),
    ("TW", "TWN", "republic of china (taiwan)|taiwan|китайская республика|тайвань"),
    ("TZ", "TZA", "tanzania|united republic of tanzania|объединенная республика танзания|танзания"),
    ("UA", "UKR", "ukraine|украина"),
    ("UG", "UGA", "republic of uganda|uganda|республика уганда|уганда"),
    ("UM", "UMI", "u.s. outlying islands|united states minor outlying islands|внешние малые о-ва (сша)|внешние малые острова сша"),
    ("US", "USA", "united states|united states of america|соединенные штаты америки|соединённые штаты америки"),
    ("UY", "URY", "oriental republic of uruguay|uruguay|восточная республика уругвай|уругвай"),
    ("UZ", "UZB", "republic of uzbekistan|uzbekistan|республика узбекистан|узбекистан"),
    ("VA", "VAT", "vatican city|vatican city state|ватикан|город-государство ватикан"),
    ("VC", "VCT", "saint vincent and the grenadines|st. vincent & grenadines|сент-винсент и гренадины"),
    ("VE", "VEN", "bolivarian republic of venezuela|venezuela|боливарианская республика венесуэла|венесуэла"),
    ("VG", "VGB", "british virgin islands|virgin islands|британские виргинские острова|виргинские о-ва (великобритания)"),
    ("VI", "VIR", "u.s. virgin islands|united states virgin islands|virgin islands of the united states|виргинские о-ва (сша)|виргинские острова|виргинские острова соединенных штатов"),
    ("VN", "VNM", "socialist republic of vietnam|vietnam|вьетнам|социалистическая республика вьетнам"),
    ("VU", "VUT", "republic of vanuatu|vanuatu|вануату|республика вануату"),
    ("WF", "WLF", "territory of the wallis and futuna islands|wallis & futuna|wallis and futuna|территория островов уоллис и футуна|уоллис и футуна"),
    ("WS", "WSM", "independent state of samoa|samoa|независимое государство самоа|самоа"),
    ("YE", "YEM", "republic of yemen|yemen|йемен|йеменская республика"),
    ("YT", "MYT", "department of mayotte|mayotte|департамент майотта|майотта"),
    ("ZA", "ZAF", "republic of south africa|south africa|южная африка|южно-африканская республика"),
    ("ZM", "ZMB", "republic of zambia|zambia|замбия|республика замбия"),
    ("ZW", "ZWE", "republic of zimbabwe|zimbabwe|зимбабве|республика зимбабве"),
];

struct LocationIndex {
    codes: HashSet<&'static str>,
    prefixes: HashMap<&'static str, &'static str>,
    by_first_token: HashMap<&'static str, Vec<(&'static str, &'static str)>>,
}

static INDEX: OnceLock<LocationIndex> = OnceLock::new();

fn index() -> &'static LocationIndex {
    INDEX.get_or_init(LocationIndex::build)
}

impl LocationIndex {
    fn build() -> Self {
        let mut codes = HashSet::with_capacity(ENTRIES.len());
        let mut prefixes = HashMap::with_capacity(ENTRIES.len() * 2 + PREFIX_ALIASES.len());
        let mut by_first_token: HashMap<&'static str, Vec<(&'static str, &'static str)>> =
            HashMap::new();

        for &(code, alpha3, names) in ENTRIES {
            codes.insert(code);
            if !IGNORED_PREFIXES.contains(&code) {
                prefixes.insert(code, code);
            }
            if !alpha3.is_empty() {
                prefixes.insert(alpha3, code);
            }
            for phrase in names.split('|').filter(|s| !s.is_empty()) {
                let first = first_alnum_token(phrase);
                if !first.is_empty() {
                    by_first_token
                        .entry(first)
                        .or_default()
                        .push((phrase, code));
                }
            }
        }
        for &(alias, code) in &PREFIX_ALIASES {
            prefixes.insert(alias, code);
        }
        for &place in &IGNORED_PLACES {
            let first = first_alnum_token(place);
            if !first.is_empty() {
                by_first_token.entry(first).or_default().push((place, ""));
            }
        }
        // Longest phrase wins at each start position (e.g. "jersey city" before "jersey",
        // "south georgia" before "georgia", "united states virgin islands" before "united states").
        for candidates in by_first_token.values_mut() {
            candidates.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(b.0)));
        }
        Self {
            codes,
            prefixes,
            by_first_token,
        }
    }
}

fn first_alnum_token(text: &str) -> &str {
    let end = text
        .find(|c: char| !c.is_alphanumeric())
        .unwrap_or(text.len());
    &text[..end]
}

fn is_regional_indicator(c: char) -> bool {
    ('\u{1F1E6}'..='\u{1F1FF}').contains(&c)
}

fn scan_flags(name: &str, idx: &LocationIndex, found: &mut HashSet<&'static str>) {
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        if !is_regional_indicator(c) {
            continue;
        }
        if let Some(&next) = chars.peek()
            && is_regional_indicator(next)
        {
            chars.next();
            let pair = [
                (c as u32 - 0x1F1E6 + u32::from(b'A')) as u8,
                (next as u32 - 0x1F1E6 + u32::from(b'A')) as u8,
            ];
            if let Ok(code) = std::str::from_utf8(&pair)
                && let Some(&canonical) = idx.codes.get(code)
            {
                found.insert(canonical);
            }
        }
    }
}

// Country codes need an explicit leading label. Ordinary words such as "in", "at", and "no"
// elsewhere in provider names are not country evidence.
fn extract_prefix(name: &str) -> Option<&str> {
    let trimmed = name.trim();
    let rest = trimmed
        .strip_prefix('[')
        .or_else(|| trimmed.strip_prefix('('))
        .unwrap_or(trimmed);
    let upper_len = rest.bytes().take_while(|b| b.is_ascii_uppercase()).count();
    if !(2..=3).contains(&upper_len) {
        return None;
    }
    let after = &rest[upper_len..];
    match after.chars().next() {
        None => Some(&rest[..upper_len]),
        Some(c) if c.is_whitespace() || matches!(c, ']' | ')' | '-' | '_' | '|' | '\u{2022}') => {
            Some(&rest[..upper_len])
        }
        Some(_) => None,
    }
}

fn scan_names(name: &str, idx: &LocationIndex, found: &mut HashSet<&'static str>) {
    let lower = name.to_lowercase();
    let mut pos = 0;
    while pos < lower.len() {
        let Some(offset) = lower[pos..].find(char::is_alphanumeric) else {
            break;
        };
        let start = pos + offset;
        let token_len = lower[start..]
            .find(|c: char| !c.is_alphanumeric())
            .unwrap_or(lower.len() - start);
        let token = &lower[start..start + token_len];
        let mut matched_len = None;
        if let Some(candidates) = idx.by_first_token.get(token) {
            let tail = &lower[start..];
            for &(phrase, code) in candidates {
                if tail.starts_with(phrase) {
                    let end = start + phrase.len();
                    let at_end = end == lower.len()
                        || !lower[end..]
                            .chars()
                            .next()
                            .is_some_and(char::is_alphanumeric);
                    if at_end {
                        if !code.is_empty() {
                            found.insert(code);
                        }
                        matched_len = Some(phrase.len());
                        break;
                    }
                }
            }
        }
        pos = start + matched_len.unwrap_or(token_len);
    }
}

fn strip_flag_pairs(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        if is_regional_indicator(c)
            && let Some(&next) = chars.peek()
            && is_regional_indicator(next)
        {
            chars.next();
            continue;
        }
        out.push(c);
    }
    out
}

fn detect_codes(name: &str) -> HashSet<&'static str> {
    let idx = index();
    let mut found = HashSet::new();
    scan_flags(name, idx, &mut found);
    scan_names(name, idx, &mut found);
    if let Some(prefix) = extract_prefix(name)
        && let Some(&code) = idx.prefixes.get(prefix)
    {
        found.insert(code);
    }
    // The EU flag often accompanies a member country, which is more specific.
    if found.len() > 1 {
        found.remove("EU");
    }
    found
}

/// Returns all recognized two-letter region codes (249 ISO alpha-2 codes + `"EU"`), sorted.
pub fn all_codes() -> Vec<&'static str> {
    ENTRIES.iter().map(|&(code, _, _)| code).collect()
}

/// Parses provider location metadata from a server name.
pub fn parse_location(name: &str) -> ParsedLocation {
    let codes = detect_codes(name);
    let russian_entry = codes.contains("RU");
    // Conflicting country labels can describe chains; do not invent an exit.
    let code = if codes.len() == 1 {
        codes.into_iter().next()
    } else {
        None
    };
    let display_name = match code {
        None => Some(name.to_owned()),
        Some(_) => {
            let stripped = strip_flag_pairs(name);
            let trimmed = stripped.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
    };
    ParsedLocation {
        code,
        russian_entry,
        display_name,
    }
}

/// Handles a `serverLocation` FFI request payload.
pub fn handle_request(request: &LocationRequest) -> Result<Value, &'static str> {
    if request.name.is_some() && request.names.is_some() {
        return Err("specify name or names, not both");
    }
    if request.name.is_none() && request.names.is_none() && !request.list_codes {
        return Err("empty server location request");
    }
    if let Some(names) = &request.names
        && names.len() > MAX_BATCH_NAMES
    {
        return Err("too many server names");
    }
    let mut response = Map::new();
    response.insert("schemaVersion".to_owned(), json!(1));
    if let Some(name) = &request.name {
        response.insert("location".to_owned(), json!(parse_location(name)));
    }
    if let Some(names) = &request.names {
        let parsed: Vec<ParsedLocation> = names.iter().map(|n| parse_location(n)).collect();
        response.insert("locations".to_owned(), json!(parsed));
    }
    if request.list_codes {
        response.insert("codes".to_owned(), json!(all_codes()));
    }
    Ok(Value::Object(response))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::{
        ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ElarniBuffer, elarni_buffer_free,
        elarni_handle_free, elarni_handle_new, elarni_request,
    };

    fn ffi_call(payload: Value) -> (u32, Value) {
        let request = serde_json::to_vec(&json!({
            "schemaVersion": 1,
            "operation": "serverLocation",
            "payload": payload,
        }))
        .unwrap();
        let handle = elarni_handle_new();
        assert!(!handle.is_null());
        let mut output = ElarniBuffer::default();
        let status =
            unsafe { elarni_request(handle, request.as_ptr(), request.len(), &mut output) };
        let body = if output.data.is_null() {
            Value::Null
        } else {
            let bytes = unsafe { std::slice::from_raw_parts(output.data, output.len) };
            serde_json::from_slice(bytes).unwrap()
        };
        unsafe {
            elarni_buffer_free(output);
            elarni_handle_free(handle);
        }
        (status, body)
    }

    #[test]
    fn desktop_ios_and_android_positive_cases() {
        let cases = [
            // Desktop & Android cases (test/server_browser_test.dart, AndroidE2E.kt)
            ("🇳🇱 Amsterdam", "NL"),
            ("Netherlands 01", "NL"),
            ("Нидерланды 02", "NL"),
            ("NL-03", "NL"),
            ("[NL] 04", "NL"),
            ("🇺🇸 New York", "US"),
            ("United Kingdom 01", "GB"),
            ("UK London", "GB"),
            ("[UK] 02", "GB"),
            ("UAE Dubai", "AE"),
            ("UAE-01", "AE"),
            ("ОАЭ 03", "AE"),
            ("CF | 🇩🇪 Frankfurt", "DE"),
            ("🇺🇸 New Jersey", "US"),
            ("🇺🇸 Jersey City", "US"),
            ("🇺🇸 New Mexico", "US"),
            ("🇺🇸 Нью-Джерси", "US"),
            ("🇺🇸 Нью-Мексико", "US"),
            ("(UK) London", "GB"),
            ("[UAE] Dubai", "AE"),
            ("Netherlands • Amsterdam 02", "NL"),
            ("NL Rotterdam", "NL"),
            ("Germany 2", "DE"),
            ("US New York", "US"),
            ("🇪🇺 Europe", "EU"),
            ("EU-01", "EU"),
            ("European Union 02", "EU"),
            ("Евросоюз 03", "EU"),
            ("Европейский союз 04", "EU"),
            ("🇪🇺 🇩🇪 Frankfurt", "DE"),
            ("🇪🇺", "EU"),
            // iOS cases (ElarniTests.swift)
            ("DE Berlin", "DE"),
            ("[DEU] Berlin", "DE"),
            ("(US) East", "US"),
            ("USA New York", "US"),
            ("CZE Prague", "CZ"),
            ("🇯🇵 Tokyo", "JP"),
            // Additional boundary, alpha-3, CLDR, and delimiter cases
            ("NL_01", "NL"),
            ("NL•01", "NL"),
            ("NL|01", "NL"),
            ("CAF Bangui", "CF"),
            ("Türkiye Istanbul", "TR"),
            ("Turkey Istanbul", "TR"),
            ("Молдова 01", "MD"),
            ("Jersey 01", "JE"),
            ("Mexico City", "MX"),
            ("United States Virgin Islands", "VI"),
            ("South Georgia 01", "GS"),
            ("Papua New Guinea", "PG"),
            ("Соединенные Штаты Америки", "US"),
            ("Соединённые Штаты Америки", "US"),
            ("RU → NL", "RU"),
        ];
        for (name, expected) in cases {
            assert_eq!(
                parse_location(name).code,
                Some(expected),
                "expected {expected} for {name:?}"
            );
        }
    }

    #[test]
    fn desktop_ios_and_android_negative_and_conflict_cases() {
        let cases = [
            "Private server",
            "Amsterdam",
            "Fast online",
            "Connect IN seconds",
            "Server in the cloud",
            "🇳🇱 → 🇩🇪",
            "Netherlands / Germany",
            "DEU Netherlands chain",
            "ZZZ unknown",
            "🇩🇪 Germany → 🇺🇸 United States",
            "🇺🇸🇨🇦 North America",
            // Cloudflare and US false-positive places
            "CF | Fast",
            "CF-01",
            "[CF] Edge",
            "New Jersey 01",
            "Jersey City",
            "New Mexico",
            "Нью-Джерси 01",
            "Нью-Мексико 02",
            // Lowercase prefix and embedded alphanumerics
            "de Berlin",
            "eu Europe",
            "Netherlands01",
            "01Netherlands",
            "ABCD test",
            "",
        ];
        for name in cases {
            assert_eq!(
                parse_location(name).code,
                None,
                "expected None for {name:?}"
            );
        }
    }

    #[test]
    fn eu_dropped_only_when_paired_with_specific_country() {
        assert_eq!(parse_location("🇪🇺 Europe").code, Some("EU"));
        assert_eq!(parse_location("🇪🇺 🇩🇪 Frankfurt").code, Some("DE"));
        assert_eq!(parse_location("🇪🇺 🇩🇪 🇺🇸 Chain").code, None);
    }

    #[test]
    fn russian_entry_tracks_chains_and_single_hops() {
        let chain = parse_location("🇷🇺 → 🇩🇪");
        assert_eq!(chain.code, None);
        assert!(chain.russian_entry);
        assert_eq!(chain.display_name.as_deref(), Some("🇷🇺 → 🇩🇪"));

        let named_chain = parse_location("Russia / Finland");
        assert_eq!(named_chain.code, None);
        assert!(named_chain.russian_entry);

        let prefix_chain = parse_location("RU → NL");
        assert_eq!(prefix_chain.code, Some("RU"));
        assert!(prefix_chain.russian_entry);

        let single_ru = parse_location("🇷🇺 Moscow relay");
        assert_eq!(single_ru.code, Some("RU"));
        assert!(single_ru.russian_entry);
        assert_eq!(single_ru.display_name.as_deref(), Some("Moscow relay"));

        let non_ru = parse_location("🇳🇱 Amsterdam");
        assert!(!non_ru.russian_entry);
    }

    #[test]
    fn display_name_strips_flags_only_when_country_resolved() {
        assert_eq!(
            parse_location("🇳🇱 Amsterdam 01").display_name.as_deref(),
            Some("Amsterdam 01")
        );
        assert_eq!(
            parse_location("🇪🇺 🇩🇪 Frankfurt").display_name.as_deref(),
            Some("Frankfurt")
        );
        assert_eq!(
            parse_location("🇩🇪 Frankfurt").display_name.as_deref(),
            Some("Frankfurt")
        );
        assert_eq!(
            parse_location("Netherlands • Amsterdam 02")
                .display_name
                .as_deref(),
            Some("Netherlands • Amsterdam 02")
        );
        assert_eq!(
            parse_location("NL Rotterdam").display_name.as_deref(),
            Some("NL Rotterdam")
        );
        assert_eq!(
            parse_location("CF | 🇩🇪 Frankfurt").display_name.as_deref(),
            Some("CF |  Frankfurt")
        );
        // Flag-only names return None so callers substitute the localized country name.
        assert_eq!(parse_location("🇪🇺").display_name, None);
        assert_eq!(parse_location("   🇳🇱   ").display_name, None);
        // Unresolved / conflicting names keep their flags intact.
        assert_eq!(
            parse_location("🇳🇱 → 🇩🇪").display_name.as_deref(),
            Some("🇳🇱 → 🇩🇪")
        );
        // Lone regional indicator is not a flag pair and stays untouched.
        assert_eq!(
            parse_location("🇩 Germany").display_name.as_deref(),
            Some("🇩 Germany")
        );
    }

    #[test]
    fn table_invariants_and_codes_list() {
        let codes = all_codes();
        assert_eq!(codes.len(), 250);
        assert!(codes.windows(2).all(|w| w[0] < w[1]));
        assert!(codes.contains(&"EU"));
        assert!(codes.contains(&"CF"));
        let idx = index();
        assert!(!idx.prefixes.contains_key("CF"));
        assert_eq!(idx.prefixes.get("CAF"), Some(&"CF"));
        assert_eq!(idx.prefixes.get("UK"), Some(&"GB"));
        assert_eq!(idx.prefixes.get("UAE"), Some(&"AE"));
    }

    #[test]
    fn ffi_single_batch_list_codes_and_validation() {
        let (status, body) = ffi_call(json!({"name": "🇳🇱 Amsterdam 01"}));
        assert_eq!(status, ELARNI_STATUS_OK);
        assert_eq!(body["schemaVersion"], 1);
        assert_eq!(
            body["location"],
            json!({"code": "NL", "russianEntry": false, "displayName": "Amsterdam 01"})
        );

        let (status, body) = ffi_call(json!({
            "names": ["🇳🇱 Amsterdam 01", "🇪🇺", "🇷🇺 → 🇩🇪", "New Jersey 01"],
            "listCodes": true,
        }));
        assert_eq!(status, ELARNI_STATUS_OK);
        assert_eq!(
            body["locations"],
            json!([
                {"code": "NL", "russianEntry": false, "displayName": "Amsterdam 01"},
                {"code": "EU", "russianEntry": false, "displayName": null},
                {"code": null, "russianEntry": true, "displayName": "🇷🇺 → 🇩🇪"},
                {"code": null, "russianEntry": false, "displayName": "New Jersey 01"},
            ])
        );
        assert_eq!(body["codes"].as_array().unwrap().len(), 250);

        // Reject invalid shapes.
        assert_eq!(ffi_call(json!({})).0, ELARNI_STATUS_INVALID_ARGUMENT);
        assert_eq!(
            ffi_call(json!({"name": "DE", "names": ["DE"]})).0,
            ELARNI_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            ffi_call(json!({"unknown": true})).0,
            ELARNI_STATUS_INVALID_ARGUMENT
        );
    }
}
