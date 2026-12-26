import html
import os
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from wardlint.core.config import load_config
from wardlint.mapping import get_references
from wardlint.remediation import get_fix


# builds the pdf audit report for a scan and returns the file path
def generate_pdf_report(scan_data, findings):
    cfg = load_config()
    reports_dir = cfg['REPORTS_DIR']
    os.makedirs(reports_dir, exist_ok=True)
    scan_id = scan_data['id']
    pdf_filename = f"wardlint_report_{scan_id}.pdf"
    pdf_path = os.path.join(reports_dir, pdf_filename)

    doc = SimpleDocTemplate(
        pdf_path,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()

    # basic text styles for the report
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=20,
        leading=24,
        textColor=colors.HexColor('#0F172A'),
        spaceAfter=6
    )

    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=11,
        leading=14,
        textColor=colors.HexColor('#64748B'),
        spaceAfter=15
    )

    section_heading = ParagraphStyle(
        'SectionHeading',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=13,
        leading=16,
        textColor=colors.HexColor('#1E293B'),
        spaceBefore=12,
        spaceAfter=8
    )

    body_style = ParagraphStyle(
        'TableBody',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=12,
        textColor=colors.HexColor('#334155')
    )

    table_header_style = ParagraphStyle(
        'TableHeader',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=9,
        leading=12,
        textColor=colors.white
    )

    story = []

    # TODO: maybe add a project logo at the top later
    story.append(Paragraph("WardLint: Web Security Audit & Report Generator", title_style))
    scan_date = scan_data.get('created_at', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
    story.append(Paragraph(f"Defensive Security Audit Report &bull; Scan ID: #{scan_id} &bull; Date: {scan_date}", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor('#3B82F6'), spaceAfter=15))

    # summary section
    score = scan_data.get('score', 0)
    risk_level = scan_data.get('risk_level', 'Unknown')

    if risk_level == 'Low Risk':
        risk_color = colors.HexColor('#16A34A')
    elif risk_level == 'Medium Risk':
        risk_color = colors.HexColor('#D97706')
    else:
        risk_color = colors.HexColor('#DC2626')

    summary_data = [
        [
            Paragraph("<b>Target Website:</b>", body_style), Paragraph(html.escape(str(scan_data.get('target_url', ''))), body_style),
            Paragraph("<b>Security Score:</b>", body_style), Paragraph(f"<b>{score} / 100</b>", body_style)
        ],
        [
            Paragraph("<b>Final URL:</b>", body_style), Paragraph(html.escape(str(scan_data.get('final_url', ''))), body_style),
            Paragraph("<b>Risk Rating:</b>", body_style), Paragraph(f"<font color='{risk_color.hexval()}'><b>{html.escape(str(risk_level))}</b></font>", body_style)
        ],
        [
            Paragraph("<b>HTTP Status Code:</b>", body_style), Paragraph(str(scan_data.get('status_code', '')), body_style),
            Paragraph("<b>HTTPS Enabled:</b>", body_style), Paragraph(html.escape(str(scan_data.get('https_enabled', ''))), body_style)
        ],
        [
            Paragraph("<b>Response Time:</b>", body_style), Paragraph(f"{scan_data.get('response_time', 0)} seconds", body_style),
            Paragraph("<b>SSL Certificate:</b>", body_style), Paragraph(html.escape(str(scan_data.get('ssl_valid', ''))), body_style)
        ],
        [
            Paragraph("<b>Server Header:</b>", body_style), Paragraph(html.escape(str(scan_data.get('server_header', ''))), body_style),
            Paragraph("<b>Content-Type:</b>", body_style), Paragraph(html.escape(str(scan_data.get('content_type', ''))), body_style)
        ]
    ]

    summary_table = Table(summary_data, colWidths=[100, 170, 100, 170])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F8FAFC')),
        ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#E2E8F0')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('PADDING', (0, 0), (-1, -1), 6),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
    ]))

    story.append(Paragraph("Executive Summary", section_heading))
    story.append(summary_table)
    story.append(Spacer(1, 15))

    # findings table
    story.append(Paragraph("Detailed Security Findings & Recommendations", section_heading))

    findings_data = [
        [
            Paragraph("<b>Category</b>", table_header_style),
            Paragraph("<b>Check Item</b>", table_header_style),
            Paragraph("<b>Status</b>", table_header_style),
            Paragraph("<b>Severity</b>", table_header_style),
            Paragraph("<b>Recommendation</b>", table_header_style)
        ]
    ]

    for item in findings:
        sev = item.get('severity', 'Info')
        if sev == 'High':
            sev_str = "<font color='#DC2626'><b>High</b></font>"
        elif sev == 'Medium':
            sev_str = "<font color='#D97706'><b>Medium</b></font>"
        elif sev == 'Low':
            sev_str = "<font color='#2563EB'><b>Low</b></font>"
        else:
            sev_str = "<font color='#16A34A'>Info</font>"

        findings_data.append([
            Paragraph(html.escape(item.get('category', '')), body_style),
            Paragraph(html.escape(item.get('check_name', '')), body_style),
            Paragraph(html.escape(item.get('status', '')), body_style),
            Paragraph(sev_str, body_style),
            Paragraph(html.escape(item.get('recommendation', '')), body_style)
        ])

    findings_table = Table(findings_data, colWidths=[90, 110, 65, 55, 220])
    findings_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1E293B')),
        ('ALIGN', (0, 0), (-1, 0), 'LEFT'),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('PADDING', (0, 0), (-1, -1), 5),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')])
    ]))

    story.append(findings_table)
    story.append(Spacer(1, 15))

    # Remediation section (full-width blocks after the table, one per failing finding)
    failing_findings = []
    for item in findings:
        check_name = item.get('check_name')
        status = item.get('status')
        refs = get_references(check_name, status)
        fix_data = get_fix(check_name, status)
        if refs or fix_data:
            failing_findings.append((item, refs, fix_data))

    if failing_findings:
        story.append(Paragraph("Remediation Guidance & References", section_heading))

        rem_heading_style = ParagraphStyle(
            'RemHeading',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=10,
            leading=13,
            textColor=colors.HexColor('#0F172A'),
            spaceBefore=4,
            spaceAfter=4
        )

        code_style = ParagraphStyle(
            'SnippetCode',
            parent=styles['Normal'],
            fontName='Courier',
            fontSize=8,
            leading=11,
            textColor=colors.HexColor('#1E293B')
        )

        for item, refs, fix_data in failing_findings:
            c_name = html.escape(item.get('check_name', ''))
            c_cat = html.escape(item.get('category', ''))
            c_stat = html.escape(item.get('status', ''))

            block_content = []
            block_content.append(Paragraph(f"<b>Check:</b> {c_name} ({c_cat}) &bull; <b>Status:</b> {c_stat}", rem_heading_style))

            if refs:
                refs_str = ", ".join([html.escape(r) for r in refs])
                block_content.append(Paragraph(f"<b>References:</b> {refs_str}", body_style))

            if fix_data:
                for key, val in fix_data.items():
                    if key == 'guidance':
                        g_text = html.escape(val)
                        block_content.append(Paragraph(f"<b>Guidance:</b> {g_text}", body_style))
                    else:
                        server_title = html.escape(key.capitalize())
                        formatted_lines = []
                        for line in val.split('\n'):
                            escaped_line = html.escape(line)
                            leading_spaces = len(line) - len(line.lstrip(' '))
                            if leading_spaces > 0:
                                escaped_line = ('&nbsp;' * (leading_spaces * 2)) + escaped_line.lstrip(' ')
                            formatted_lines.append(escaped_line)
                        snippet_html = "<br/>".join(formatted_lines)
                        block_content.append(Spacer(1, 2))
                        block_content.append(Paragraph(f"<b>{server_title}:</b>", body_style))
                        block_content.append(Paragraph(f"<font name='Courier' size=8>{snippet_html}</font>", code_style))

            block_content.append(Spacer(1, 4))

            rem_table = Table([[block_content]], colWidths=[540])
            rem_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F8FAFC')),
                ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#CBD5E1')),
                ('PADDING', (0, 0), (-1, -1), 8),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ]))
            story.append(rem_table)
            story.append(Spacer(1, 6))

    disclaimer_style = ParagraphStyle(
        'Disclaimer',
        parent=styles['Italic'],
        fontSize=8,
        leading=11,
        textColor=colors.HexColor('#94A3B8')
    )
    story.append(Spacer(1, 10))
    story.append(Paragraph("<b>Disclaimer:</b> WardLint performs non-intrusive, safe configuration checks only. No active exploitation, injection, or brute-force tests were conducted.", disclaimer_style))

    doc.build(story)
    return pdf_path
