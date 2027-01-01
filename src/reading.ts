import {
  readingEntries,
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Scope & sources panel and the Challenge card also point at papers from inside their own
 * panels. They name each paper by its DOI (or official source) in the Further reading list, with
 * the short name the card's links show. */

const GMW = '10.1145/28395.28420';
const GOLDREICH = 'https://www.wisdom.weizmann.ac.il/~oded/PSX/prot.pdf';
const YAO = '10.1109/SFCS.1982.38';
const EGL = '10.1145/3812.3818';
const CO = '10.1007/978-3-319-22174-8_3';
const GIR = '10.1016/j.ipl.2020.105975';
const BEAVER = '10.1007/3-540-46766-1_34';
const IKNP = '10.1007/978-3-540-45146-4_9';
const TINYOT = '10.1007/978-3-642-32009-5_40';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [GMW]: 'Goldreich, Micali and Wigderson (STOC 1987)',
  [GOLDREICH]: 'Goldreich, Secure Multi-Party Computation (2002 draft)',
  [YAO]: 'Yao (FOCS 1982)',
  [EGL]: 'Even, Goldreich and Lempel (CACM 1985)',
  [CO]: 'Chou and Orlandi (LATINCRYPT 2015)',
  [GIR]: 'Genç, Iovino and Rial (IPL 2020)',
  [BEAVER]: 'Beaver (CRYPTO 1991)',
  [IKNP]: 'Ishai, Kilian, Nissim and Petrank (CRYPTO 2003)',
  [TINYOT]: 'Nielsen, Nordholt, Orlandi and Burra (CRYPTO 2012)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences, each after its exhibit label, make up those entries'
 * notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  'panel-wires': [
    { paper: GMW, why: 'The completeness theorem: any function can be computed privately against any number of passive (semi-honest) parties. The extended abstract splits every variable into pieces, one per party, and multiplies pieces with an oblivious transfer; the XOR-share form run here is the one Goldreich later wrote down.' },
    { paper: GOLDREICH, why: 'The protocol exactly as this lab runs it: every wire split into two bits over GF(2), addition gates local (Construction 2.2.10), and each multiplication gate a 1-out-of-4 OT of the four entries c1 + (a1 + i)(b1 + j) (Construction 2.2.7).' },
    { paper: YAO, why: 'Opens with the millionaires’ problem — two people learning who is richer without revealing their wealth — the comparison circuit this exhibit runs.' },
  ],
  'panel-and': [
    { paper: EGL, why: 'The one-out-of-two oblivious transfer, implemented from any public-key cryptosystem: the sender offers two messages and the receiver reads one while the sender cannot tell which. An AND gate needs the 1-out-of-4 form.' },
    { paper: CO, why: 'The OT this lab computes: the sender sends S = yB once, the receiver sends R = cS + xB, and the sender hashes y(R − jS) for every j. Lemma 1 shows R is independent of the choice — the table of equal points in this exhibit.' },
    { paper: GIR, why: 'Points out a flaw in the proceedings version’s proof of composable security for a corrupted sender; the revised paper withdrew that claim. The lab uses the OT only between semi-honest parties.' },
  ],
  'panel-beaver': [
    { paper: BEAVER, why: 'Circuit randomization: precompute random products before the inputs exist, then each multiplication costs one round of opening two masked values. The triples here are made from two oblivious transfers each.' },
    { paper: IKNP, why: 'OT extension: a few public-key OTs turned into as many OTs as a circuit needs using only symmetric cryptography — how real GMW systems pay for an OT per AND gate. Not built here; every OT on this page is a public-key OT.' },
    { paper: CO, why: 'The same OT, used in its 1-out-of-2 form to make each Beaver triple’s two cross terms.' },
  ],
  'panel-views': [
    { paper: GOLDREICH, why: 'Privacy in the semi-honest model is defined by simulation: a party’s view must be producible from its own input and output alone. This exhibit illustrates the idea with coupled reruns, one for every input with the same output — a witness of the coupling, not a simulator or a proof.' },
    { paper: CO, why: 'Lemma 1 (a receiver’s message is independent of its choice) is what makes Alice’s view identical; Bob’s view relies on the Diffie–Hellman assumption in the group.' },
  ],
  'panel-lies': [
    { paper: GMW, why: 'Defines the passive adversary, who follows the prescribed program, against the malicious one, who may deviate; the protocol run here is the one for passive adversaries.' },
    { paper: TINYOT, why: 'Notes that in an OT-based semi-honest protocol either party could replace the value on any internal wire, and puts a MAC M = K ⊕ xΔ on every bit — the comparison protocol in this exhibit, with a dealer in place of their OT-based setup.' },
  ],
  challenge: [
    { paper: GOLDREICH, why: 'The game’s first exercise is the semi-honest protocol against a party that deviates, outside the model the protocol was built for.' },
    { paper: TINYOT, why: 'The MACs on bits the second and third exercises use: a flipped bit no longer matches its MAC unless the global key is guessed.' },
  ],
} as const;

/** The exhibit names that head each note in the Further reading list. */
export const EXHIBIT_LABELS: Readonly<Record<keyof typeof EXHIBIT_NOTES, string>> = {
  'panel-wires': 'Shares on every wire',
  'panel-and': 'An AND gate by oblivious transfer',
  'panel-beaver': 'Beaver triples, side by side',
  'panel-views': 'What each party sees',
  'panel-lies': 'A party that lies',
  challenge: 'Challenge',
};

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

/** The papers the exhibits cite, each with its exhibit notes. */
export function readingSources() {
  return readingEntries(EXHIBIT_READING);
}
