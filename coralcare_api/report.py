"""PDF report of the CoralCare observations for administrators (FR8)."""
import io
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import CondPageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

OCEAN = colors.HexColor("#00695C")
LIGHT = colors.HexColor("#E0F2F1")
GRID = colors.HexColor("#B0BEC5")


def _styles():
    ss = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=ss["Title"], fontSize=18, textColor=OCEAN, alignment=TA_LEFT, spaceAfter=2),
        "sub": ParagraphStyle("s", parent=ss["Normal"], fontSize=9, textColor=colors.grey),
        "h": ParagraphStyle("h", parent=ss["Heading2"], fontSize=12, textColor=OCEAN, spaceBefore=10, spaceAfter=4),
        "cell": ParagraphStyle("c", parent=ss["Normal"], fontSize=7.5, leading=9),
        "note": ParagraphStyle("n", parent=ss["Normal"], fontSize=8, textColor=colors.grey),
    }


def _table(rows, widths, st, header=True, zebra=True):
    data = [[Paragraph(escape(str(c)), st["cell"]) if not isinstance(c, Paragraph) else c for c in r] for r in rows]
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [("GRID", (0, 0), (-1, -1), 0.4, GRID), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), OCEAN), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white)]
        data[0] = [Paragraph(f"<font color='white'><b>{escape(str(c))}</b></font>", st["cell"]) for c in rows[0]]
        t = Table(data, colWidths=widths, repeatRows=1)
    if zebra:
        for i in range(1 if header else 0, len(rows)):
            if i % 2 == 0:
                style.append(("BACKGROUND", (0, i), (-1, i), LIGHT))
    t.setStyle(TableStyle(style))
    return t


def _sst(v):
    return f"{v:.1f} °C" if isinstance(v, (int, float)) else "-"


def _label(v):
    return (v or "").replace(" Coral", "")


def build_report(s, records, now=None):
    """Returns the PDF bytes. `s` holds the admin statistics, `records` the observations (newest first)."""
    now = now or datetime.now()
    st = _styles()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=14 * mm, rightMargin=14 * mm,
                            topMargin=12 * mm, bottomMargin=14 * mm, title="CoralCare Coral Health Report",
                            author="CoralCare")
    W = doc.width
    story = [Paragraph("CoralCare Coral Health Report", st["title"]),
             Paragraph(f"Coral Health Monitoring and Early Bleaching Detection System &nbsp;•&nbsp; "
                       f"Generated {now.strftime('%d %B %Y, %H:%M')}", st["sub"]), Spacer(1, 6)]

    # 1. summary
    sst = s.get("sst_summary") or {}
    total = s.get("total", 0)
    summary = [
        ["Measure", "Value", "Measure", "Value"],
        ["Registered users", s.get("total_users", 0), "Observations (excluding rejected)", total],
        ["Healthy coral", s.get("healthy", 0), "Bleached coral", f"{s.get('bleached', 0)} ({s.get('bleached_percent', 0)}%)"],
        ["Verified by administrator", s.get("verified", 0), "Pending review", s.get("pending", 0)],
        ["Rejected images", s.get("rejected", 0), "Locations recorded", s.get("locations", 0)],
        ["Average SST", _sst(sst.get("average")), "SST range", f"{_sst(sst.get('minimum'))} to {_sst(sst.get('maximum'))}"],
        ["Average SST, healthy records", _sst(sst.get("healthy_average")),
         "Average SST, bleached records", _sst(sst.get("bleached_average"))],
    ]
    story += [Paragraph("1. Summary", st["h"]), _table(summary, [W * 0.22, W * 0.18, W * 0.3, W * 0.3], st)]

    # 2. monthly trend
    trend = s.get("trend") or []
    if trend:
        rows = [["Month", "Healthy", "Bleached", "Total", "Bleached %"]]
        for m in trend:
            t = m["healthy"] + m["bleached"]
            try:
                month = datetime.strptime(m["month"], "%Y-%m").strftime("%B %Y")
            except ValueError:
                month = m["month"]
            rows.append([month, m["healthy"], m["bleached"], t, f"{round(100 * m['bleached'] / t, 1)}%" if t else "-"])
        story += [CondPageBreak(40 * mm), Paragraph("2. Observations per month (last six months)", st["h"]),
                  _table(rows, [W * 0.3, W * 0.15, W * 0.15, W * 0.15, W * 0.15], st)]

    # 3. sites
    sites = s.get("sites") or []
    if sites:
        rows = [["Site", "Observations", "Healthy", "Bleached", "Bleached %", "Average SST", "Last observed"]]
        for x in sites:
            rows.append([x["site_name"], x["total"], x["healthy"], x["bleached"], f"{x['bleached_percent']}%",
                         _sst(x.get("average_sst")), str(x.get("last_observed") or "-")[:10]])
        story += [CondPageBreak(40 * mm), Paragraph("3. Observations by site", st["h"]),
                  _table(rows, [W * 0.3, W * 0.11, W * 0.1, W * 0.1, W * 0.11, W * 0.12, W * 0.16], st)]

    # 4. risk areas
    zones = s.get("zones") or []
    story += [CondPageBreak(40 * mm), Paragraph("4. Bleaching-risk areas", st["h"])]
    if zones:
        rows = [["Risk", "Centre (lat, lon)", "Observations", "Bleached", "Average SST", "Highest SST", "Last bleaching"]]
        for z in zones:
            rows.append([z["risk"], f"{z['latitude']:.4f}, {z['longitude']:.4f}", z["total"],
                         f"{z['bleached']} ({z['bleached_percent']}%)", _sst(z.get("average_sst")),
                         _sst(z.get("max_sst")), str(z.get("last_bleached") or "-")[:10]])
        story.append(_table(rows, [W * 0.1, W * 0.2, W * 0.12, W * 0.14, W * 0.13, W * 0.13, W * 0.18], st))
    else:
        story.append(Paragraph("No moderate or high-risk areas.", st["note"]))

    # 5. all observations
    rows = [["#", "Date", "Observer", "Site", "AI result", "Confidence", "Final label", "Review", "Reason", "SST"]]
    for r in records:
        rows.append([r["record_id"], str(r.get("upload_date") or "")[:16], r.get("user_name") or "-",
                     r.get("site_name") or "-", _label(r["prediction"]), f"{100 * float(r['confidence']):.1f}%",
                     _label(r.get("final_label")), r.get("review_status") or "Pending", r.get("review_reason") or "-",
                     _sst(r.get("sst"))])
    story += [CondPageBreak(50 * mm), Paragraph(f"5. All observations ({len(records)})", st["h"]),
              _table(rows, [W * 0.05, W * 0.11, W * 0.11, W * 0.18, W * 0.07, W * 0.08, W * 0.07, W * 0.07,
                            W * 0.18, W * 0.08], st)]
    story += [Spacer(1, 6), Paragraph("Statistics use the administrator's label when a record has been verified, "
                                      "otherwise the AI result. Rejected images are excluded from the statistics.",
                                      st["note"])]

    def footer(canvas, d):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.grey)
        canvas.drawString(d.leftMargin, 8 * mm, "CoralCare Coral Health Report")
        canvas.drawRightString(d.leftMargin + d.width, 8 * mm, f"Page {d.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
