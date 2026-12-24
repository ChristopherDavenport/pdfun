# Test fonts

Files of the Noto fonts for the tests of text shaping and of fonts with CFF
outlines. They are under the SIL Open Font License 1.1, in OFL.txt, with the
copyright lines the fonts state. They are not part of anything the library
ships: only tests import this package.

## Unchanged

The .ttf files (unhinted, TrueType outlines) and NotoSansHebrew-Regular.otf
(unhinted, CFF outlines, not CID-keyed) are as published.

Source: https://github.com/notofonts/notofonts.github.io at commit
5b8d3fe826672e27798b74bb5216d58eb9cb554a, each file from
https://raw.githubusercontent.com/notofonts/notofonts.github.io/5b8d3fe826672e27798b74bb5216d58eb9cb554a/fonts/<Family>/unhinted/<ttf or otf>/<File>

| File | Copyright | Licence | SHA-256 |
|---|---|---|---|
| NotoSansHebrew-Regular.ttf | 2024 The Noto Project Authors (https://github.com/notofonts/hebrew) | OFL-1.1 | 04272f5600d0ec816d31d0df73b23aa8d3501ea359ebe820da31c11ffcf00853 |
| NotoSansHebrew-Regular.otf | 2024 The Noto Project Authors (https://github.com/notofonts/hebrew) | OFL-1.1 | 2551f8af9ede3cf55c4c975eec5fd743fed0722067a6b36494ec12c508ae103c |
| NotoNaskhArabic-Regular.ttf | 2022 The Noto Project Authors (https://github.com/notofonts/arabic) | OFL-1.1 | c34fdbd98af4dbc45ca192a23d2eeb77032add83086f5fe32957d23b3f36b221 |
| NotoSansDevanagari-Regular.ttf | 2022 The Noto Project Authors (https://github.com/notofonts/devanagari) | OFL-1.1 | 9c7d935139ea6a1e6ad9dbac4f6d27ece1e04bca8123c8888d00a0f9df4724cd |
| NotoSansTamil-Regular.ttf | 2022 The Noto Project Authors (https://github.com/notofonts/tamil) | OFL-1.1 | 6634d9cc97a726e670df41281dd32b167a6b9b71f2036e19671ff08fdde0c292 |
| NotoSansThai-Regular.ttf | 2022 The Noto Project Authors (https://github.com/notofonts/thai) | OFL-1.1 | d4303fe9c63ebb72759ca8b6d2040c8ae81689f7d08d7b91c656154382b49313 |
| NotoSansSinhala-Regular.ttf | 2022 The Noto Project Authors (https://github.com/notofonts/sinhala) | OFL-1.1 | 46d5b54952a624e6e3981e0968aecc5464f3b1081131dd7a1fcd42fbf7966471 |
| NotoSansKhmer-Regular.ttf | 2022 The Noto Project Authors (https://github.com/notofonts/khmer) | OFL-1.1 | 60c10dbfae33a44f1897cd939789bd173aedb7c7dc0a9af389a737e33cb7e548 |
| NotoSansMyanmar-Regular.ttf | 2022 The Noto Project Authors (https://github.com/notofonts/myanmar) | OFL-1.1 | f4be6ef43871516d8347c5217a2033991b8ecda2dd1200007c2fb431a66d64db |

## Cut down

NotoSansCJKjp-Regular-subset.otf is a modified version of Noto Sans CJK JP
(CFF outlines, CID-keyed, several font dictionaries, local and global
subroutines): only the glyphs of the characters of
NotoSansCJKjp-Regular-subset.txt and no layout tables. Copyright © 2014-2021
Adobe (http://www.adobe.com/), with Reserved Font Name "Source"; OFL-1.1.

Source: https://github.com/notofonts/noto-cjk at commit
523d033d6cb47f4a80c58a35753646f5c3608a78 (tag Sans2.004),
Sans/OTF/Japanese/NotoSansCJKjp-Regular.otf, SHA-256
68a3fc98800b2a27b371f2fb79991daf3633bd89309d4ffaa6946fd587f375b5.

Made with hb-subset (HarfBuzz) 9.0.0:

```
hb-subset --text-file=NotoSansCJKjp-Regular-subset.txt --layout-features="" \
  --drop-tables+=GSUB,GPOS,GDEF,BASE,VORG,vhea,vmtx,DSIG \
  --output-file=NotoSansCJKjp-Regular-subset.otf NotoSansCJKjp-Regular.otf
```

SHA-256 of the result:
4e7abaf121fcfc8d917d24e0bc70ad251cf2472c107e1e155e48e2ff9c5d6161
