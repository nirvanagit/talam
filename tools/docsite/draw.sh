#!/usr/bin/env bash
# Draws the Mermaid diagrams of the published pages in the website's colours,
# as diagrams/<hash of the source>.svg. Use with `make docs-diagrams`. Needs
# Node.js and Chrome; MMDC names another mermaid-cli, PUPPETEER_CONFIG its
# browser settings.
set -euo pipefail
cd "$(dirname "$0")"
mmdc=${MMDC:-npx --yes @mermaid-js/mermaid-cli@12.2.0}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

go run . -mermaid "$tmp"
# Placeholder colours: the last step replaces them with the website's, which
# also follow the reader's light or dark setting.
cat > "$tmp/config.json" <<'JSON'
{"theme": "base", "look": "classic", "htmlLabels": false, "flowchart": {"htmlLabels": false, "curve": "basis", "nodeSpacing": 40, "rankSpacing": 44},
 "themeVariables": {
  "useGradient": false, "dropShadow": "none",
  "fontFamily": "Inter, system-ui, sans-serif", "fontSize": "15px",
  "background": "#fefefe", "primaryColor": "#fefefe", "primaryTextColor": "#0b1221", "primaryBorderColor": "#46556b",
  "secondaryColor": "#fefefe", "tertiaryColor": "#f3f4f7", "textColor": "#0b1221", "titleColor": "#0b1221",
  "lineColor": "#0f766f", "clusterBkg": "#f3f4f7", "clusterBorder": "#d5dae2", "edgeLabelBackground": "#fefefe",
  "transitionColor": "#0f766f", "transitionLabelColor": "#0b1221", "stateLabelColor": "#0b1221", "specialStateColor": "#0f766f"}}
JSON
rm -f diagrams/*.svg
for f in "$tmp"/*.mmd; do
  name=$(basename "$f" .mmd)
  $mmdc -q -c "$tmp/config.json" ${PUPPETEER_CONFIG:+-p "$PUPPETEER_CONFIG"} -I "d$name" -b transparent -i "$f" -o "$tmp/$name.svg"
  sed -E 's/#fefefe/var(--bg)/gI; s/#f3f4f7/var(--panel)/gI; s/#d5dae2/var(--line)/gI; s/#46556b/var(--soft)/gI
    s/#0b1221/var(--ink)/gI; s/#0f766f/var(--teal)/gI; s/max-width: ([0-9.]+)px/--w: \1px/; s/([0-9]\.[0-9]{2})[0-9]+/\1/g' "$tmp/$name.svg" > "diagrams/$name.svg"
  echo "diagrams/$name.svg"
done
