# SPDX-FileCopyrightText: 2026 Philip Eklöf
#
# SPDX-License-Identifier: Apache-2.0

# Post-processes go-md2man's output (sed -E) so that what's typed, such as
# options, commands and dates, keeps ASCII hyphens in UTF-8 output, while
# hyphens of prose, such as "in-memory", stay breakable hyphens.

# Start from plain hyphens, as go-md2man escapes some versions' hyphens.
s/\\-/-/g

# Don't hyphenate, which would split what's typed, as options and paths, at
# line ends. go-md2man's .nh comes before .TH, which turns hyphenation back
# on. HY (groff 1.23) also keeps later macros, as of links, from doing so.
/^\.TH /{
	i\
.nr HY 0
	a\
.nh
}

# The NAME line, and the name and date in the header and footer.
s/^apk-piv-sign - /apk\\-piv\\-sign \\- /
/^\.TH /s/-/\\-/g

# Code blocks are typed whole, with the tildes and carets below too. groff
# draws a plain quote or backtick as a typographic one.
/^\.EX$/,/^\.EE$/{
	s/-/\\-/g
	s/~/\\(ti/g
	s/\^/\\(ha/g
	s/'/\\(aq/g
	s/`/\\(ga/g
	b
}

# Bold and italic spans, up to the next font change, one hyphen at a time.
:span
s/(\\f[BI](([^\\]|\\[^f])*([^\\]|\\-))?)-/\1\\-/
t span

# A tilde, as for home, stays ASCII: groff draws a plain ~ as a raised one.
s/~/\\(ti/g

# A caret, as in revisions and patterns, stays ASCII too: groff draws a
# plain ^ as a modifier circumflex.
s/\^/\\(ha/g
