"""
summarizer.py
-------------
Non-LLM extractive analysis of scraped text: TextRank sentence ranking
(TF-IDF + cosine-similarity graph + PageRank, per Mihalcea & Tarau 2004),
TF-IDF keyword extraction, and near-duplicate paragraph removal.

Everything here is classical NLP / linear algebra -- no generative model is
used anywhere. The full original text is NEVER discarded: this module only
*ranks* and *selects* sentences for the "Key Points" summary boxes; the
complete extracted text and all code blocks are always written to the PDF
verbatim in a later "Full Reference" section.

Only two third-party deps are used: `networkx` (graph + pagerank) which is
already available in this environment. TF-IDF itself is hand-rolled so we
avoid a scikit-learn dependency.
"""

import math
import re
from collections import Counter, defaultdict

import networkx as nx

_STOPWORDS = set("""
a an the this that these those is are was were be been being am
of in on at by for with about against between into through during
before after above below to from up down out off over under again
further then once here there when where why how all any both each
few more most other some such no nor not only own same so than too
very s t can will just don should now and or but if while as it its
it's i you he she we they what which who whom his her their our your
my me him them us do does did doing have has had having would could
shall might must also however therefore thus e.g. i.e. etc
""".split())

_SENT_SPLIT_RE = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'\(])")
_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_+#.-]{1,}")


def split_sentences(text):
    text = re.sub(r"\s+", " ", text).strip()
    if not text:
        return []
    parts = _SENT_SPLIT_RE.split(text)
    return [p.strip() for p in parts if len(p.strip()) > 0]


def tokenize(text):
    return [w.lower() for w in _WORD_RE.findall(text) if w.lower() not in _STOPWORDS and len(w) > 1]


# ------------------------------------------------------------- TF-IDF ----

def _tf(tokens):
    counts = Counter(tokens)
    total = max(len(tokens), 1)
    return {w: c / total for w, c in counts.items()}


def build_tfidf_vectors(token_lists):
    """token_lists: list of token lists (one per sentence/document).
    Returns list of {term: tfidf} dicts."""
    n_docs = len(token_lists)
    df = Counter()
    for tokens in token_lists:
        for w in set(tokens):
            df[w] += 1

    idf = {w: math.log((n_docs + 1) / (freq + 1)) + 1 for w, freq in df.items()}

    vectors = []
    for tokens in token_lists:
        tf = _tf(tokens)
        vectors.append({w: tf_val * idf.get(w, 0.0) for w, tf_val in tf.items()})
    return vectors


def cosine_sim(vec_a, vec_b):
    if not vec_a or not vec_b:
        return 0.0
    common = set(vec_a) & set(vec_b)
    if not common:
        return 0.0
    dot = sum(vec_a[w] * vec_b[w] for w in common)
    norm_a = math.sqrt(sum(v * v for v in vec_a.values()))
    norm_b = math.sqrt(sum(v * v for v in vec_b.values()))
    if norm_a == 0 or norm_b == 0:
        return 0.0
    return dot / (norm_a * norm_b)


# ------------------------------------------------------------ TextRank ----

def textrank_summarize(paragraphs, max_sentences=6, similarity_threshold=0.05):
    """Extractive summary via TextRank over sentences pooled from `paragraphs`.

    Returns the top-ranked sentences IN THEIR ORIGINAL ORDER (so the summary
    still reads coherently), never inventing or rewriting text -- every
    sentence is copied verbatim from the source.
    """
    sentences = []
    for p in paragraphs:
        sentences.extend(split_sentences(p))

    # de-duplicate identical/near-identical sentences before ranking
    sentences = _dedupe_sentences(sentences)

    if len(sentences) <= max_sentences:
        return sentences  # nothing to trim; already concise

    token_lists = [tokenize(s) for s in sentences]
    vectors = build_tfidf_vectors(token_lists)

    graph = nx.Graph()
    graph.add_nodes_from(range(len(sentences)))
    for i in range(len(sentences)):
        for j in range(i + 1, len(sentences)):
            sim = cosine_sim(vectors[i], vectors[j])
            if sim > similarity_threshold:
                graph.add_edge(i, j, weight=sim)

    try:
        scores = nx.pagerank(graph, weight="weight", max_iter=200)
    except nx.PowerIterationFailedConvergence:
        scores = {i: 1.0 for i in range(len(sentences))}

    ranked_idx = sorted(scores, key=scores.get, reverse=True)[:max_sentences]
    ranked_idx.sort()  # restore original reading order
    return [sentences[i] for i in ranked_idx]


def _dedupe_sentences(sentences, jaccard_threshold=0.85):
    kept = []
    kept_sets = []
    for s in sentences:
        words = set(tokenize(s))
        if not words:
            continue
        is_dupe = False
        for ks in kept_sets:
            union = words | ks
            if not union:
                continue
            jac = len(words & ks) / len(union)
            if jac >= jaccard_threshold:
                is_dupe = True
                break
        if not is_dupe:
            kept.append(s)
            kept_sets.append(words)
    return kept


# --------------------------------------------------------- keywords ----

def extract_keywords(text_blocks, top_k=15):
    """Document-level TF-IDF keyword extraction, treating each text block as
    a 'sentence' in the corpus so frequent-but-common terms across the whole
    page/topic are down-weighted relative to distinctive terminology."""
    token_lists = [tokenize(b) for b in text_blocks if b.strip()]
    if not token_lists:
        return []

    vectors = build_tfidf_vectors(token_lists)
    agg = defaultdict(float)
    for vec in vectors:
        for term, score in vec.items():
            agg[term] += score

    ranked = sorted(agg.items(), key=lambda kv: kv[1], reverse=True)
    return [term for term, _ in ranked[:top_k] if len(term) > 2]


def dedupe_paragraphs_across_pages(pages_paragraphs, jaccard_threshold=0.88):
    """pages_paragraphs: list of (page_id, [paragraph_text, ...]).
    Returns the same structure with near-duplicate paragraphs (common across
    mirrored/boilerplate sections of a doc site) dropped, keeping the FIRST
    occurrence. This reduces redundancy without ever rewriting content."""
    seen_sets = []
    result = []
    for page_id, paragraphs in pages_paragraphs:
        kept = []
        for para in paragraphs:
            words = set(tokenize(para))
            if not words:
                kept.append(para)
                continue
            is_dupe = False
            for ws in seen_sets:
                union = words | ws
                if union and len(words & ws) / len(union) >= jaccard_threshold:
                    is_dupe = True
                    break
            if not is_dupe:
                seen_sets.append(words)
                kept.append(para)
        result.append((page_id, kept))
    return result
