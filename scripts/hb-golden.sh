#!/bin/sh
# Writes what HarfBuzz's own hb-shape makes of the cases our shaping is
# compared with:
#
#   font/testdata/hb-golden.txt from hb-cases.txt, for TestShapeAsHarfBuzz of
#   package font;
#   internal/draw/testdata/lines-golden.txt from lines-cases.txt, for
#   TestLinesAsHarfBuzz of package draw.
#
# It needs docker and an image with hb-shape (alpine's harfbuzz-utils has it):
# PDFUN_HB_IMAGE names it, pdfun-hb by default.
#
# A case is a line of fields separated by tabs: the font's file name in
# internal/testfonts, the script, the direction, the text, and optionally the
# text before and after it, "-" for none. A golden line is the case followed by
# hb-shape's output. A line that starts with "line" heads the runs of a
# composed line, and is copied as it is. A font named with a suffix, such as
# X.ttf-U+0645, is X.ttf here: the test takes the character out of it, which
# leaves the glyphs as they are.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
image=${PDFUN_HB_IMAGE:-pdfun-hb}

shape() {
	docker run --rm --network none \
		-v "$root/internal/testfonts:/fonts:ro" \
		-v "$root/$1:/data:ro" \
		-e cases="$2" \
		"$image" sh -euc '
tab=$(printf "\t")
echo "# Written by scripts/hb-golden.sh with $(hb-shape --version | head -n 1)."
grep -v -e "^#" -e "^$" "/data/$cases" | while IFS="$tab" read -r font script direction text before after; do
	if [ "$font" = line ]; then
		printf "line\t%s\t%s\t%s\n" "$script" "$direction" "$text"
		continue
	fi
	name=$font
	[ "${before:--}" = - ] && before=
	[ "${after:--}" = - ] && after=
	# hb-shape writes the context it is given to standard error, so that is
	# shown only when it fails.
	out=$(hb-shape --font-file="/fonts/${name%-U+*}" --font-funcs=ot --font-size=upem \
		--script="$script" --direction="$direction" --language=und \
		--cluster-level=0 --no-glyph-names \
		--text-before="$before" --text-after="$after" --text="$text" 2>/tmp/err) ||
		{ cat /tmp/err >&2; exit 1; }
	printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$font" "$script" "$direction" "$text" "${before:--}" "${after:--}" "$out"
done
' >"$root/$1/$3.new"
	mv "$root/$1/$3.new" "$root/$1/$3"
}

shape font/testdata hb-cases.txt hb-golden.txt
shape internal/draw/testdata lines-cases.txt lines-golden.txt
