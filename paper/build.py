"""Build the manuscript and a source-only submission package with its test drivers."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from zipfile import ZipFile, ZIP_DEFLATED

HERE = Path(__file__).resolve().parent
OUT = HERE.parent / "output" / "pdf"
ANC = (
    "README.md",
    "playground.py",
    "experiment/README.md",
    "experiment/Cargo.toml",
    "experiment/Cargo.lock",
    "experiment/src/main.rs",
    "experiment/src/bin/observer.rs",
)


def build():
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        package = root / "oasi-arxiv.zip"
        with ZipFile(package, "w", compression=ZIP_DEFLATED) as archive:
            archive.write(HERE / "main.tex", "main.tex")
            for name in ANC:
                archive.write(HERE / name, "anc/" + name)
        with ZipFile(package) as archive:
            archive.extractall(root)
        for _ in range(2):
            subprocess.run(
                ["pdflatex", "-interaction=nonstopmode", "-halt-on-error",
                 "-no-shell-escape", "-file-line-error", "main.tex"],
                cwd=root, check=True,
            )
        log = (root / "main.log").read_text(errors="replace")
        if "Overfull" in log or "undefined references" in log:
            raise RuntimeError("Check layout and references in the LaTeX source.")
        pages = re.search(r"Output written on main\.pdf \((\d+) page", log)[1]
        source = (root / "main.tex").read_text()
        title = re.search(r"pdftitle=\{([^}]+)\}", source)[1]
        author = re.search(r"pdfauthor=\{([^}]+)\}", source)[1]
        abstract = source.split(r"\lead{Abstract}", 1)[1].split(r"\par\endgroup", 1)[0].strip()
        if len(abstract) > 1920:
            raise ValueError("Check arXiv abstract length.")
        comments = f"{pages} pages, 1 figure, 2 tables. Includes reproducibility code for OASI draft-01."
        metadata = (
            f"Title\n{title}\n\nAuthors\n{author}\n\n"
            f"Abstract\n{abstract}\n\nComments\n{comments}\n"
        )
        (OUT / "oasi-metadata.txt").write_text(metadata, encoding="ascii")
        shutil.copyfile(root / "main.pdf", OUT / "oasi-draft-01.pdf")
        shutil.copyfile(package, OUT / package.name)


if __name__ == "__main__":
    build()
