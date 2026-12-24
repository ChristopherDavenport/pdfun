#!/bin/sh
# Writes font/testdata/hb-golden.txt, what HarfBuzz's own hb-shape makes of
# the cases in font/testdata/hb-cases.txt, which TestShapeAsHarfBuzz compares
# package font's shaping with.
#
# It needs docker and an image with hb-shape (alpine's harfbuzz-utils has it):
# PDFUN_HB_IMAGE names it, pdfun-hb by default.
#
# A case is a line of fields separated by tabs: the font's file name in
# internal/testfonts, the script, the direction, the text, and optionally the
# text before and after it, "-" for none. A golden line is the case followed by
# hb-shape's output.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
image=${PDFUN_HB_IMAGE:-pdfun-hb}
golden=$root/font/testdata/hb-golden.txt

docker run --rm --network none \
	-v "$root/internal/testfonts:/fonts:ro" \
	-v "$root/font/testdata:/data:ro" \
	"$image" sh -euc '
tab=$(printf "\t")
echo "# Written by scripts/hb-golden.sh with $(hb-shape --version | head -n 1)."
grep -v -e "^#" -e "^$" /data/hb-cases.txt | while IFS="$tab" read -r font script direction text before after; do
	context=
	[ "${before:--}" = - ] && before=
	[ "${after:--}" = - ] && after=
	# hb-shape writes the context it is given to standard error, so that is
	# shown only when it fails.
	out=$(hb-shape --font-file="/fonts/$font" --font-funcs=ot --font-size=upem \
		--script="$script" --direction="$direction" --language=und \
		--cluster-level=0 --no-glyph-names \
		--text-before="$before" --text-after="$after" --text="$text" 2>/tmp/err) ||
		{ cat /tmp/err >&2; exit 1; }
	printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$font" "$script" "$direction" "$text" "${before:--}" "${after:--}" "$out"
done
' >"$golden.new"
mv "$golden.new" "$golden"
