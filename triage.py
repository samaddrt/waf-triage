"""Build a self-contained review of one WAF log and an optional nginx log."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from logs import collect


ROOT = Path(__file__).resolve().parent


def render(data, demo=False):
    packed = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    # User strings stay inside a non-executable JSON element.
    safe = packed.replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026")
    page = (ROOT / "template.html").read_text(encoding="utf-8")
    page = page.replace("/* STYLE */", (ROOT / "style.css").read_text(encoding="utf-8"))
    page = page.replace("/* SCRIPT */", (ROOT / "review.js").read_text(encoding="utf-8"))
    digest = sha256(packed.encode()).hexdigest()[:24]
    return (page.replace("__DATASET__", digest)
            .replace("__SOURCE__", "Демо" if demo else "Локальный отчёт")
            .replace("__EVENTS__", safe))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("waf", nargs="?", type=Path)
    parser.add_argument("--nginx", type=Path)
    parser.add_argument("-o", "--output", type=Path, default=Path("report.html"))
    args = parser.parse_args()
    demo = args.waf is None
    if demo and args.nginx is not None:
        parser.error("укажите файл WAF для сопоставления с nginx")
    waf = args.waf or ROOT / "examples/waf.jsonl"
    nginx = ROOT / "examples/nginx.jsonl" if demo else args.nginx
    target = args.output.resolve()
    if target.suffix.lower() != ".html" or target in {x.resolve() for x in (waf, nginx, ROOT / "template.html") if x}:
        parser.error("выберите отдельный HTML-файл отчёта")
    try:
        data = collect(waf, nginx)
        target.write_text(render(data, demo), encoding="utf-8")
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(f"{target} — запросов {len(data['events'])}, повторов {data['repeats']}")


if __name__ == "__main__":
    main()
