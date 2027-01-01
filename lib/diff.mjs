/*
 * Fuzzy near-match & character-level diff diagnostics for edit_block
 * Design inspired by Desktop Commander MCP (MIT License — see THIRD_PARTY_LICENSES.md)
 */

function charDiff(expected, actual) {
  let prefixLen = 0;
  const minLen = Math.min(expected.length, actual.length);
  while (prefixLen < minLen && expected[prefixLen] === actual[prefixLen]) {
    prefixLen += 1;
  }
  let suffixLen = 0;
  while (
    suffixLen < minLen - prefixLen &&
    expected[expected.length - 1 - suffixLen] === actual[actual.length - 1 - suffixLen]
  ) {
    suffixLen += 1;
  }
  const commonPrefix = expected.slice(0, prefixLen);
  const commonSuffix = suffixLen > 0 ? expected.slice(expected.length - suffixLen) : '';
  const removed = expected.slice(prefixLen, expected.length - suffixLen);
  const added = actual.slice(prefixLen, actual.length - suffixLen);
  return `${commonPrefix}{-${removed}-}{+${added}+}${commonSuffix}`;
}

function similarityScore(a, b) {
  if (!a.length && !b.length) return 1;
  if (!a.length || !b.length) return 0;
  const maxLen = Math.max(a.length, b.length);
  let prefix = 0;
  const minLen = Math.min(a.length, b.length);
  while (prefix < minLen && a[prefix] === b[prefix]) prefix += 1;
  let suffix = 0;
  while (suffix < minLen - prefix && a[a.length - 1 - suffix] === b[b.length - 1 - suffix]) suffix += 1;
  // Also count matching bigrams in the middle
  const midA = a.slice(prefix, a.length - suffix);
  const midB = b.slice(prefix, b.length - suffix);
  let bigramMatches = 0;
  if (midA.length >= 2 && midB.length >= 2) {
    const counts = new Map();
    for (let i = 0; i < midA.length - 1; i++) {
      const bg = midA.slice(i, i + 2);
      counts.set(bg, (counts.get(bg) || 0) + 1);
    }
    for (let i = 0; i < midB.length - 1; i++) {
      const bg = midB.slice(i, i + 2);
      const c = counts.get(bg) || 0;
      if (c > 0) {
        bigramMatches += 1;
        counts.set(bg, c - 1);
      }
    }
  }
  return (prefix + suffix + bigramMatches) / maxLen;
}

export function buildNearMatchDiff(fileContent, oldString) {
  const fileLines = fileContent.split(/\r?\n/);
  const targetLines = oldString.split(/\r?\n/);
  const winSize = Math.max(1, targetLines.length);
  if (fileLines.length === 0 || oldString.length > 4000) return '';

  let bestScore = 0;
  let bestStart = -1;
  let bestCandidate = '';
  const maxStart = Math.max(0, fileLines.length - winSize);

  for (let i = 0; i <= maxStart; i++) {
    const candidate = fileLines.slice(i, i + winSize).join('\n');
    const score = similarityScore(oldString, candidate);
    if (score > bestScore) {
      bestScore = score;
      bestStart = i;
      bestCandidate = candidate;
    }
  }

  if (bestScore < 0.45 || bestStart < 0) return '';
  const diffStr = charDiff(oldString, bestCandidate).slice(0, 800);
  const pct = Math.round(bestScore * 100);
  return `\nClosest match at line ${bestStart + 1} (${pct}% similar):\n${diffStr}`;
}
