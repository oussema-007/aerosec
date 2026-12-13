# Internship report sources

LaTeX sources for the OACA summer internship report, in English and French (same content, same figures).

| File | What it is |
|---|---|
| `aerosec.tex` | English report (35 pages) |
| `aerosec_fr.tex` | French report (34 pages) — needs the `babel-french` package (`texlive-lang-french` on Debian/Ubuntu) |
| `img/` | Screenshots (`figNN.png`, taken from the demo recording) and the three architecture diagrams (`diag3_topo_fr.png` is the French-labelled topology) |
| `tekup_logo.png`, `oaca_logo.png` | Cover logos |
| `pdf/` | The compiled reports |

Build (run three times so the table of contents and cross-references settle):

```bash
pdflatex aerosec.tex && pdflatex aerosec.tex && pdflatex aerosec.tex
pdflatex aerosec_fr.tex && pdflatex aerosec_fr.tex && pdflatex aerosec_fr.tex
```
