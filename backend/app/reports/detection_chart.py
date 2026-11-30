"""Одна векторная диаграмма с числовой легендой для печати и HTML."""
from reportlab.graphics.shapes import Circle, Drawing, Rect, String, Wedge
from reportlab.lib import colors

from .detection_xlsx import PALETTE


def drawing(categories, font):
    categories = [c for c in categories if c["key"] != "other" or c["count"]]
    total = sum(c["count"] for c in categories)
    chart = Drawing(430, max(120, 22 * len(categories)))
    center = chart.height / 2
    chart.add(Circle(65, center, 48, strokeColor=None, fillColor=colors.HexColor("#DDE4EA")))
    angle = 90
    for i, row in enumerate(categories):
        color = colors.HexColor("#" + PALETTE[row["key"]])
        percent = row["count"] / total if total else 0
        end = angle - percent * 360
        if percent:
            chart.add(Wedge(65, center, 48, end, angle, fillColor=color, strokeColor=None))
        angle = end
        y = center + (len(categories) - 1) * 10 - 20 * i
        chart.add(Rect(142, y - 2, 8, 8, strokeColor=None, fillColor=color))
        chart.add(String(159, y - 2, row["label"], fontName=font, fontSize=10))
        chart.add(String(409, y - 2, f'{row["count"]:,}   ·   {percent:.1%}'.replace(",", " ").replace(".", ","), fontName=font, fontSize=10, textAnchor="end"))
    chart.add(Circle(65, center, 31, fillColor=colors.white, strokeColor=None))
    chart.add(String(65, center - 4, str(total), fontName=font, textAnchor="middle", fontSize=13))
    return chart
