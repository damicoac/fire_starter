// sitemap-shared.js — sitemap tree/filter semantics shared by the netmap SVG
// engine (netmap.js) and the Sitemap tree view (views/sitemap.js). Pure ports
// of src/tui/sitemap.go and matrix.SiteNode.SortedChildren.
// Zero dependencies.

/** Mirrors src/tui/sitemap.go siteFilter.matches: structural (0) never
 * matches; no3xx hides 300≤s<400, no4xx hides s≥400. */
export function filterMatches(filter, statusCode) {
  const s = statusCode | 0;
  if (filter === 'no3xx') return s >= 300 && s < 400;
  if (filter === 'no4xx') return s >= 400;
  return false;
}

/** Mirrors src/tui/sitemap.go joinSitePath. */
export function joinSitePath(parent, segment) {
  if (parent === '/') return '/' + segment;
  return parent + '/' + segment;
}

/** Mirror of matrix.SiteNode.SortedChildren: [path, node] entries of
 * node.children, alphabetical by path key. */
export function sortedChildren(node) {
  const kids = node && node.children ? Object.entries(node.children) : [];
  kids.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return kids;
}

/** Count visible descendants of node under filter. */
export function countDescendants(node, filter) {
  let n = 0;
  for (const [, child] of sortedChildren(node)) {
    if (filterMatches(filter, child.status_code || 0)) continue;
    n += 1 + countDescendants(child, filter);
  }
  return n;
}
