'use strict';
// Candidates for personal data that rules alone can't judge: full names of people and street addresses.
// Only these candidates go to the local AI, which decides "real person / sample / public figure / not a name".
// Ordinary comments and UI texts (in any language) are never sent as "possible private notes".

// Common first names (German, English and frequent international ones). Words that are also everyday
// English/German words (Max, Will, Mark, Frank, Grace, June …) are left out on purpose.
const FIRST_NAMES = new Set(`
aaron adam adrian ahmed aisha alex alexander alexandra ali alina amelie amy ana andrea andreas andrew angela anja anna anne annika anton antonia arthur ben benedikt benjamin bernd birgit bjoern björn brian bruno carina carl carla carlos carmen caroline charlotte chiara chris christian christina christine christoph christopher claudia clara daniel daniela david denise dennis diana dieter dirk dominik doris edith elena elias elif elisabeth elke ella emil emilia emily emma eric erik erika eva fabian felix finn florian franziska friedrich gabriele georg gerhard giulia greta gregor gudrun günter guenter hanna hannah hannes hans harald heike heinrich helen helena helga helmut henrik henry hilde holger ida ilse ines ingrid isabel isabella jakob jan jana janina jannik jasmin jennifer jens jessica joachim johanna johannes jonas jonathan josef joseph julia julian juliane jürgen juergen justus karin karl karolina katharina kathrin katja kevin kim klara klaus konrad kristina lara larissa laura lea lena lennard lennart leon leonie liam lina linda lisa lorenz lotta louis luca lucas luis luisa lukas magdalena maja manfred manuel manuela marc marcel marco maria marie marina mario marion marius markus marlene martin martina marvin mathias matteo matthias mats maximilian melanie melissa mia michael michaela michelle milan mira mohammed moritz nadine natalie nicole niklas nico nicolas nils nina noah noel ole olga oliver olivia oskar pascal patrick paul paula peter petra philipp pia rafael ralf rebecca reinhard renate robert robin roland rolf ronja rosa ruth sabine sabrina samuel sandra sara sarah sascha sebastian simon simone sofia sonja sophia sophie stefan stefanie steffen stephan susanne svenja sven tanja theo theresa thomas tim timo tobias torsten ulrich ursula uwe valentin valentina vanessa vera verena viktor viktoria walter werner wolfgang yannick yasmin yusuf zoe
james john robert michael william david richard joseph thomas charles christopher daniel matthew anthony donald steven paul andrew joshua kenneth kevin brian george timothy ronald edward jason jeffrey ryan jacob gary nicholas eric jonathan stephen larry justin scott brandon benjamin samuel gregory alexander patrick jack dennis jerry tyler aaron jose adam nathan henry zachary douglas peter kyle noah ethan jeremy walter christian keith roger terry austin sean gerald carl harold dylan arthur lawrence jordan jesse bryan billy bruce gabriel joe logan alan juan albert willie elijah randy wayne vincent philip eugene russell bobby harry johnny howard
mary patricia jennifer linda elizabeth barbara susan jessica sarah karen lisa nancy betty sandra margaret ashley kimberly emily donna michelle carol amanda melissa deborah stephanie rebecca sharon laura cynthia dorothy amy kathleen angela shirley brenda emma anna pamela nicole samantha katherine christine helen debra rachel carolyn janet maria catherine heather diane olivia julie joyce victoria ruth virginia lauren kelly christina joan evelyn judith andrea hannah megan cheryl jacqueline martha madison teresa gloria sara janice ann kathryn abigail sophia frances jean alice judy isabella julia beverly denise marilyn amber danielle brittany diana natalie charlotte marie kayla alexis lori
`.trim().split(/\s+/));

const PARTICLE = '(?:(?:von|van|de|der|den|du|zu|da|di|del|le|la|ter|ten)\\s+){0,2}';
const WORD = "\\p{Lu}\\p{Ll}{1,}(?:-\\p{Lu}\\p{Ll}+)?";
const NAME_RE = new RegExp(`(?<![\\p{L}\\p{N}_])(${WORD})\\s+(?:(${WORD})\\s+)?${PARTICLE}(\\p{Lu}\\p{Ll}{2,}(?:-\\p{Lu}\\p{Ll}+)?)(?![\\p{L}\\p{N}_])`, 'gu');

// Words that look like a surname after a first name but are not ("Martin Luther" stays a name – the AI sorts out public figures).
const NOT_SURNAME = new Set('der die das und oder mit von für fuer the and for with from says said hat ist war wird will kann soll muss was is are has have had did does'.split(' '));

const STREET_SUFFIX = '(?:straße|strasse|str\\.|weg|gasse|platz|allee|ring|damm|ufer|chaussee|steig|pfad|markt)';
const STREET_RES = [
  // Lindenstraße 14, Am Hang-Weg 3a
  new RegExp(`(?<![\\p{L}\\p{N}_])\\p{Lu}[\\p{L}.-]*${STREET_SUFFIX}\\s+\\d{1,4}\\s?[a-zA-Z]?(?![\\p{L}\\p{N}_])`, 'giu'),
  // Berliner Straße 5, Alte Gasse 12
  new RegExp(`(?<![\\p{L}\\p{N}_])\\p{Lu}\\p{Ll}+\\s+(?:Straße|Strasse|Str\\.|Weg|Gasse|Platz|Allee|Ring|Damm|Ufer|Chaussee)\\s+\\d{1,4}\\s?[a-zA-Z]?(?![\\p{L}\\p{N}_])`, 'gu'),
  // 742 Evergreen Terrace, 10 Downing Street
  /(?<![\p{L}\p{N}_])\d{1,5}\s+(?:\p{Lu}\p{Ll}+\s+){1,3}(?:Street|St\.|Road|Rd\.|Avenue|Ave\.|Lane|Ln\.|Drive|Dr\.|Boulevard|Blvd\.?|Court|Ct\.|Terrace|Place|Pl\.|Way)(?![\p{L}\p{N}_])/gu,
];
// Obvious sample data that never needs the AI.
const SAMPLE_RE = /\b(john|jane)\s+doe\b|mustermann|musterfrau|musterstra|beispielstra|example|sample|^(alice|bob)\b|main street|evergreen terrace|baker street|downing street|sesame street/i;

function nameCandidates(line) {
  const out = [];
  const re = new RegExp(NAME_RE.source, NAME_RE.flags);
  let m;
  while ((m = re.exec(line))) {
    const first = m[1].split('-')[0].toLowerCase();
    const last = m[3].toLowerCase();
    // "Anna Maria" (two first names) or "Paul says" is not a full name
    if (!FIRST_NAMES.has(first) || NOT_SURNAME.has(last) || (!m[2] && FIRST_NAMES.has(last))) {
      re.lastIndex = m.index + m[1].length; // "Algorithmus von Donald Knuth": try again from the next word
      continue;
    }
    const value = m[0];
    if (!SAMPLE_RE.test(value)) out.push({ type: 'name', value, start: m.index, end: m.index + value.length });
  }
  return out;
}

function addressCandidates(line) {
  const out = [];
  for (const re of STREET_RES) {
    re.lastIndex = 0;
    for (const m of line.matchAll(re)) {
      if (SAMPLE_RE.test(m[0])) continue;
      if (out.some(o => m.index < o.end && m.index + m[0].length > o.start)) continue;
      // add "79098 Freiburg" right after the street to the same finding
      const rest = line.slice(m.index + m[0].length).match(/^,?\s+\d{4,5}\s+\p{Lu}\p{Ll}+/u);
      const value = m[0] + (rest ? rest[0] : '');
      out.push({ type: 'address', value, start: m.index, end: m.index + value.length });
    }
  }
  return out;
}

// All candidates in one line; overlapping ones are dropped (address wins).
function candidates(line) {
  if (!line || line.length > 2000 || !/\p{Lu}/u.test(line)) return [];
  const addr = addressCandidates(line);
  const names = nameCandidates(line).filter(n => !addr.some(a => n.start < a.end && n.end > a.start));
  return [...addr, ...names];
}

module.exports = { candidates, FIRST_NAMES, SAMPLE_RE };
