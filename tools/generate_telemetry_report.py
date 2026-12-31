#!/usr/bin/env python3
"""Generate a self-contained telemetry summary and interactive HTML report."""
from __future__ import annotations
import argparse, csv, html, json, statistics
from collections import defaultdict
from pathlib import Path

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("csv", type=Path)
    parser.add_argument("--html", type=Path)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    rows = list(csv.DictReader(args.csv.open(newline="")))
    series = defaultdict(list)
    for row in rows:
        try:
            value = float(row["value"])
        except (KeyError, TypeError, ValueError):
            continue
        key = (row["ecu_id"], row["pid"], row.get("unit", ""))
        series[key].append((int(row["elapsed_ms"]), value))
    summary = []
    for (ecu, pid, unit), points in sorted(series.items()):
        values = [value for _, value in points]
        summary.append({"ecu_id": ecu, "pid": pid, "unit": unit, "samples": len(values), "min": min(values), "max": max(values), "average": statistics.fmean(values)})
    output = {"source": str(args.csv), "rows": len(rows), "series": summary}
    json_path = args.json or args.csv.with_suffix(".summary.json")
    json_path.write_text(json.dumps(output, indent=2) + "\n")
    html_path = args.html or args.csv.with_suffix(".html")
    payload = json.dumps({f"{ecu} {pid} ({unit})": points for (ecu, pid, unit), points in sorted(series.items())})
    table = "".join(f"<tr><td>{html.escape(item['ecu_id'])}</td><td>{html.escape(item['pid'])}</td><td>{html.escape(item['unit'])}</td><td>{item['samples']}</td><td>{item['min']:.3f}</td><td>{item['max']:.3f}</td><td>{item['average']:.3f}</td></tr>" for item in summary)
    html_path.write_text(f'''<!doctype html><meta charset="utf-8"><title>TopScan telemetry report</title>
<style>body{{font:14px system-ui;margin:2rem}}canvas{{border:1px solid #ccc;max-width:100%}}table{{border-collapse:collapse}}td,th{{padding:.35rem .6rem;border:1px solid #ddd}}</style>
<h1>TopScan telemetry report</h1><p>Source: <code>{html.escape(str(args.csv))}</code>; rows: {len(rows)}</p>
<label>Series <select id="series"></select></label><canvas id="chart" width="1100" height="420"></canvas>
<table><thead><tr><th>ECU</th><th>PID</th><th>Unit</th><th>Samples</th><th>Min</th><th>Max</th><th>Average</th></tr></thead><tbody>{table}</tbody></table>
<script>const data={payload};const select=document.querySelector('#series');const canvas=document.querySelector('#chart');const ctx=canvas.getContext('2d');
Object.keys(data).forEach(k=>select.add(new Option(k,k)));function draw(){{ctx.clearRect(0,0,canvas.width,canvas.height);const points=data[select.value]||[];if(!points.length)return;const vals=points.map(p=>p[1]), lo=Math.min(...vals), hi=Math.max(...vals), span=hi-lo||1;ctx.beginPath();points.forEach((p,i)=>{{const x=45+i*(canvas.width-65)/Math.max(1,points.length-1),y=canvas.height-35-(p[1]-lo)*(canvas.height-65)/span;i?ctx.lineTo(x,y):ctx.moveTo(x,y)}});ctx.strokeStyle='#1769aa';ctx.lineWidth=2;ctx.stroke();ctx.fillText(`min ${{lo.toFixed(2)}}  max ${{hi.toFixed(2)}}`,45,18)}}select.onchange=draw;select.selectedIndex=0;draw();</script>
''')
    print(f"report={html_path} summary={json_path} series={len(summary)}")

if __name__ == "__main__":
    main()
