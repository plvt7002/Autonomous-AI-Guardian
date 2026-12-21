"""Automated Generator for AEGIS Round 2 Visual Prototype Presentation Dossier.

Executes deterministic demo state, captures genuine high-resolution screenshots
from the running Streamlit dashboard via Playwright, generates the architecture
& scope specification, and compiles everything into a polished 6-page landscape PDF.
"""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import time

# Ensure project root is in sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from playwright.sync_api import sync_playwright
from reportlab.lib import colors
from reportlab.lib.pagesizes import landscape, letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    Image,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from PIL import Image as PILImage, ImageDraw, ImageFont

from dashboard.demo_runner import DemoOrchestrator
from dashboard.api_client import reset_all_backend_state, fetch_alerts, fetch_mitigation_actions, fetch_fraud_rings

ASSETS_DIR = PROJECT_ROOT / "round2_assets"
SCREENSHOTS_DIR = ASSETS_DIR / "screenshots"
PDF_PATH = ASSETS_DIR / "AEGIS_Round2_Visual_Prototype.pdf"

STREAMLIT_URL = "http://localhost:8501"


def setup_demo_state():
    """Initialize consistent deterministic state across all subsystems and verify via FastAPI."""
    print("--- Setting up deterministic demo state ---")
    orchestrator = DemoOrchestrator.get_instance()
    orchestrator.reset_demo()
    
    # Run steps 1 through 5, 7, 8, and 10 to establish active PortScan, C2 anomaly, Fraud Ring, SOAR actions & Copilot report
    steps_to_run = [1, 2, 3, 4, 5, 7, 8, 10]
    for step in steps_to_run:
        res = orchestrator.execute_step(step)
        print(f"Executed Step {step}: {res.get('status')} - {res.get('name')}")
    
    # Verify authoritative FastAPI backend state directly
    print("--- Verifying Authoritative FastAPI State ---")
    import httpx
    with httpx.Client(base_url="http://localhost:8000", timeout=5.0) as client:
        alerts = client.get("/api/v1/alerts").json()
        actions = client.get("/api/v1/soar/actions").json()
        rings = client.get("/api/v1/fraud/rings").json()
        graph = client.get("/api/v1/fraud/graph").json()
        copilot = client.get("/api/v1/copilot/status").json()

    print(f"✓ FastAPI Alerts: {len(alerts)} (IDs: {[a['id'] for a in alerts]})")
    print(f"✓ FastAPI Actions: {len(actions)}")
    pending = [a for a in actions if a.get("status") == "PENDING_APPROVAL"]
    print(f"✓ FastAPI Pending Approvals: {len(pending)} ({[a.get('action_type') for a in pending]})")
    print(f"✓ FastAPI Fraud Rings: {len(rings)}")
    print(f"✓ FastAPI Graph Topology: {len(graph.get('nodes', []))} nodes, {len(graph.get('edges', []))} edges")
    print(f"✓ FastAPI Copilot Status: {copilot.get('active_provider')} ({copilot.get('cached_reports_count')} cached)")

    # Strict assertions for presentation readiness
    assert len(alerts) >= 3, f"Expected >= 3 alerts, got {len(alerts)}"
    assert any("portscan" in a["id"].lower() for a in alerts), "Missing PortScan alert in backend!"
    assert any("c2" in a["id"].lower() for a in alerts), "Missing C2 anomaly alert in backend!"
    assert len(actions) >= 4, f"Expected >= 4 mitigation actions, got {len(actions)}"
    assert len(pending) >= 2, f"Expected >= 2 pending approvals, got {len(pending)}"
    assert len(rings) >= 1, "Expected >= 1 fraud ring in backend!"
    assert len(graph.get("nodes", [])) >= 50, "Expected >= 50 nodes in fraud graph!"


def select_tab(page, tab_name):
    """Switch to a tab in the Streamlit UI using reliable selectors."""
    print(f"Switching to tab: {tab_name}...")
    loc = page.locator(f'div[data-testid="stTab"]:has-text("{tab_name}"), button[data-baseweb="tab"]:has-text("{tab_name}"), [role="tab"]:has-text("{tab_name}")')
    if loc.count() > 0:
        loc.first.click()
        time.sleep(2.5)
        return True
    print(f"Warning: Tab '{tab_name}' not found by selector.")
    return False


def capture_screenshots():
    """Capture genuine screenshots from the live Streamlit dashboard using Playwright."""
    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    print("--- Launching Playwright Chromium to capture screenshots ---")
    
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        # 16:9 widescreen 1920x1080 at device_scale_factor=2
        context = browser.new_context(
            viewport={"width": 1920, "height": 1080},
            device_scale_factor=2,
        )
        page = context.new_page()
        
        # 1. Page 1: Overview
        print("Capturing 01_aegis_soc_overview.png...")
        page.goto(STREAMLIT_URL, wait_until="networkidle", timeout=30000)
        time.sleep(3.5)
        select_tab(page, "Overview")
        page.screenshot(path=str(SCREENSHOTS_DIR / "01_aegis_soc_overview.png"), full_page=False)
        print("✓ Saved 01_aegis_soc_overview.png")
        
        # 2. Page 2: Network Defense
        print("Capturing 02_network_defense_investigation.png...")
        select_tab(page, "Network Defense")
        page.mouse.wheel(0, 360)
        time.sleep(2.0)
        page.screenshot(path=str(SCREENSHOTS_DIR / "02_network_defense_investigation.png"), full_page=False)
        print("✓ Saved 02_network_defense_investigation.png")
        
        # 3. Page 3: Fraud Intelligence
        print("Capturing 03_fraud_graph_intelligence.png...")
        select_tab(page, "Fraud Intelligence")
        time.sleep(5.0)  # Allow PyVis graph iframe physics to stabilize
        page.screenshot(path=str(SCREENSHOTS_DIR / "03_fraud_graph_intelligence.png"), full_page=False)
        print("✓ Saved 03_fraud_graph_intelligence.png")
            
        # 4. Page 4: SOAR Response
        print("Capturing 04_soar_automated_mitigation.png...")
        select_tab(page, "SOAR Response")
        time.sleep(2.0)
        page.screenshot(path=str(SCREENSHOTS_DIR / "04_soar_automated_mitigation.png"), full_page=False)
        print("✓ Saved 04_soar_automated_mitigation.png")
            
        # 5. Page 5: AI Copilot
        print("Capturing 05_ai_copilot_investigation_report.png...")
        select_tab(page, "AI Copilot")
        time.sleep(2.0)
        gen_btn = page.locator('button:has-text("Generate Report")')
        if gen_btn.count() > 0:
            gen_btn.first.click()
            time.sleep(3.0)
        page.mouse.wheel(0, 200)
        time.sleep(2.0)
        page.screenshot(path=str(SCREENSHOTS_DIR / "05_ai_copilot_investigation_report.png"), full_page=False)
        print("✓ Saved 05_ai_copilot_investigation_report.png")
            
        browser.close()
    print("--- Completed dashboard screenshots capture ---")


def generate_architecture_diagram():
    """Create a high-resolution dark enterprise architecture and scope diagram."""
    print("--- Generating 06_architecture_and_scope.png ---")
    width, height = 3400, 1900
    img = PILImage.new("RGB", (width, height), color="#090d16")
    draw = ImageDraw.Draw(img)
    
    # Try loading fonts or fallback
    try:
        font_title = ImageFont.truetype("/System/Library/Fonts/Helvetica.ttc", 60)
        font_sub = ImageFont.truetype("/System/Library/Fonts/Helvetica.ttc", 32)
        font_header = ImageFont.truetype("/System/Library/Fonts/Helvetica.ttc", 30)
        font_item_title = ImageFont.truetype("/System/Library/Fonts/Helvetica.ttc", 24)
        font_badge = ImageFont.truetype("/System/Library/Fonts/Helvetica.ttc", 18)
        font_caption = ImageFont.truetype("/System/Library/Fonts/Helvetica.ttc", 20)
        font_legend = ImageFont.truetype("/System/Library/Fonts/Helvetica.ttc", 22)
    except Exception:
        font_title = font_sub = font_header = font_item_title = font_badge = font_caption = font_legend = ImageFont.load_default()
    
    # Title Header
    draw.text((100, 70), "AEGIS System Architecture & Implementation Scope", fill="#f8fafc", font=font_title)
    draw.text((100, 145), "Autonomous AI SOC Guardian for Network Defense, Threat Intelligence & Fraud Ring Detection", fill="#94a3b8", font=font_sub)
    
    # Status Scope Legend Box
    draw.rectangle([2100, 65, 3300, 160], fill="#0f172a", outline="#334155", width=2)
    
    # Legend items: BUILT, SIMULATED, ROADMAP
    # BUILT
    draw.rounded_rectangle([2130, 95, 2250, 135], radius=6, fill="#065f46", outline="#10b981", width=2)
    draw.text((2150, 105), "BUILT", fill="#a7f3d0", font=font_badge)
    draw.text((2265, 105), "Implemented", fill="#cbd5e1", font=font_legend)
    
    # SIMULATED
    draw.rounded_rectangle([2480, 95, 2630, 135], radius=6, fill="#78350f", outline="#f59e0b", width=2)
    draw.text((2500, 105), "SIMULATED", fill="#fde68a", font=font_badge)
    draw.text((2645, 105), "Safe Sandbox / Mock Data", fill="#cbd5e1", font=font_legend)
    
    # ROADMAP
    draw.rounded_rectangle([3000, 95, 3140, 135], radius=6, fill="#1e1b4b", outline="#6366f1", width=2)
    draw.text((3020, 105), "ROADMAP", fill="#c7d2fe", font=font_badge)
    draw.text((3155, 105), "Future", fill="#cbd5e1", font=font_legend)
    
    # Draw Architecture Pipeline Stages (5 Columns)
    stages = [
        {
            "num": "1",
            "title": "Ingestion & Stream",
            "x": 100, "w": 600,
            "items": [
                ("In-Process Broker Fallback", "BUILT", "Deterministic streaming engine for standalone demo environments."),
                ("FastAPI REST Endpoints", "BUILT", "Async ingestion endpoints for alerts, telemetry, and fraud events."),
                ("Network Event Schemas", "BUILT", "Strict Pydantic models for network flows, alerts, and SOAR actions."),
                ("Apache Kafka Cluster", "ROADMAP", "Distributed production cluster (skipped gracefully offline)."),
            ]
        },
        {
            "num": "2",
            "title": "Detection & Graph AI",
            "x": 750, "w": 600,
            "items": [
                ("Supervised XGBoost Model", "BUILT", "Multiclass intrusion classification (PortScan, BruteForce, DoS)."),
                ("Isolation Forest + Autoencoder", "BUILT", "Ensemble anomaly detection for previously unseen attack behavior."),
                ("GraphSAGE GNN Ring Detection", "BUILT", "Heterogeneous graph neural network for syndicate discovery."),
                ("Deterministic NetworkX Engine", "BUILT", "Graph clustering and connected component analysis baseline."),
            ]
        },
        {
            "num": "3",
            "title": "Enrichment & MITRE",
            "x": 1400, "w": 600,
            "items": [
                ("Local SQLite IOC Cache", "BUILT", "Offline reputation & threat actor cache with microsecond query latency."),
                ("MITRE ATT&CK Matrix v14.1", "BUILT", "Validated tactic & technique mapping (T1046, T1071, T1110)."),
                ("SHAP Explanatory Attributions", "BUILT", "Top feature importance attributions for analyst transparency."),
                ("AlienVault OTX Live Feeds", "SIMULATED", "Optional threat intelligence provider with offline mock fallback."),
            ]
        },
        {
            "num": "4",
            "title": "SOAR & Response",
            "x": 2050, "w": 600,
            "items": [
                ("Autonomous Policy Engine", "BUILT", "Automated low-risk containment (BLOCK_IP, MFA_REQUIRED)."),
                ("Human-in-the-Loop Approvals", "BUILT", "Analyst approval gate for high-impact actions (ISOLATE, FREEZE)."),
                ("Measured Latency Pipeline", "BUILT", "Empirical timestamp math tracking total detect-to-respond latency."),
                ("Host Firewall Mutation", "SIMULATED", "Safe SQLite sandbox state (preserves developer host safety)."),
            ]
        },
        {
            "num": "5",
            "title": "Analyst Copilot & UI",
            "x": 2700, "w": 600,
            "items": [
                ("Streamlit SOC Console", "BUILT", "Dark enterprise command center across 6 synchronized tabs."),
                ("Offline Template Provider", "BUILT", "Evidence-bounded structured report synthesis (deterministic)."),
                ("Anti-Hallucination Guardrails", "BUILT", "Telemetry grounding scanner & strict MITRE accuracy validation."),
                ("Cloud LLM Integration", "ROADMAP", "HTTP API adapter for commercial production LLMs."),
            ]
        }
    ]
    
    y_top = 210
    box_height = 1580
    
    badge_colors = {
        "BUILT": {"fill": "#065f46", "outline": "#10b981", "text": "#a7f3d0"},
        "SIMULATED": {"fill": "#78350f", "outline": "#f59e0b", "text": "#fde68a"},
        "ROADMAP": {"fill": "#1e1b4b", "outline": "#6366f1", "text": "#c7d2fe"},
    }
    
    for s in stages:
        sx, sw = s["x"], s["w"]
        # Outer Card
        draw.rounded_rectangle([sx, y_top, sx + sw, y_top + box_height], radius=12, fill="#0f172a", outline="#1e293b", width=3)
        
        # Stage Header
        draw.rounded_rectangle([sx, y_top, sx + sw, y_top + 80], radius=12, fill="#131d31", outline="#2563eb", width=2)
        draw.text((sx + 20, y_top + 24), f"STAGE {s['num']}: {s['title']}", fill="#60a5fa", font=font_header)
        
        # Sub-items
        cur_y = y_top + 105
        for name, status, desc in s["items"]:
            # Item Box
            draw.rounded_rectangle([sx + 16, cur_y, sx + sw - 16, cur_y + 340], radius=8, fill="#0b0f19", outline="#334155", width=2)
            
            # Item title
            draw.text((sx + 30, cur_y + 24), name, fill="#f8fafc", font=font_item_title)
            
            # Status Badge
            b_info = badge_colors[status]
            bw = 110 if status != "SIMULATED" else 145
            bx = sx + sw - 32 - bw
            draw.rounded_rectangle([bx, cur_y + 18, bx + bw, cur_y + 54], radius=6, fill=b_info["fill"], outline=b_info["outline"], width=1)
            draw.text((bx + 12, cur_y + 26), status, fill=b_info["text"], font=font_badge)
            
            # Description text (wrapped)
            words = desc.split()
            lines = []
            cur_line = []
            for w in words:
                cur_line.append(w)
                if len(" ".join(cur_line)) > 38:
                    lines.append(" ".join(cur_line))
                    cur_line = []
            if cur_line:
                lines.append(" ".join(cur_line))
                
            desc_y = cur_y + 80
            for l in lines[:5]:
                draw.text((sx + 30, desc_y), l, fill="#94a3b8", font=font_caption)
                desc_y += 34
                
            cur_y += 365
            
    # Save Image
    out_path = SCREENSHOTS_DIR / "06_architecture_and_scope.png"
    img.save(out_path, quality=95)
    print(f"Architecture diagram saved to: {out_path}")


def build_pdf_dossier():
    """Assemble the 6-page landscape visual presentation PDF using ReportLab."""
    print("--- Compiling PDF Dossier with ReportLab ---")
    
    # 16:9 widescreen proportions (11in x 6.1875in or standard landscape Letter 11 x 8.5)
    # We use landscape Letter for maximum compatibility and readable margin
    page_width, page_height = landscape(letter)
    
    doc = SimpleDocTemplate(
        str(PDF_PATH),
        pagesize=(page_width, page_height),
        leftMargin=30,
        rightMargin=30,
        topMargin=25,
        bottomMargin=25,
    )
    
    styles = getSampleStyleSheet()
    
    title_style = ParagraphStyle(
        "PageTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=15,
        leading=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=2,
    )
    
    subtitle_style = ParagraphStyle(
        "PageSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#475569"),
        spaceAfter=6,
    )
    
    caption_style = ParagraphStyle(
        "CaptionStyle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#334155"),
    )
    
    story = []
    
    pages_meta = [
        {
            "img": "01_aegis_soc_overview.png",
            "title": "Page 1: AEGIS SOC Command Console & Integrated Incident Overview",
            "subtitle": "ZÉPHYR 2026 AI Hackathon (PS-9) · Real-Time Incident Telemetry & 4-Stage Lifecycle Flow",
            "desc": "<b>Overview Dashboard:</b> Real-time metric cards (Alerts, Auto-Contained, Pending Approvals, Median Detect-to-Respond Latency) derived directly from backend state. Below the KPI strip, the integrated incident view displays the full lifecycle of a selected incident across Detect, Enrich, Respond, and Assist stages."
        },
        {
            "img": "02_network_defense_investigation.png",
            "title": "Page 2: Network Threat Defense & Deep-Dive Telemetry Inspection",
            "subtitle": "Supervised ML Classification (XGBoost) · SHAP Explainability · MITRE ATT&CK T1046",
            "desc": "<b>Network Intrusion Detection:</b> Live stream telemetry filterable by severity and category. Detailed inspector highlights PortScan detection with 98.5% confidence, top SHAP feature attributions (dst_port_count, syn_flag_ratio), local threat intelligence reputation (85/100), and MITRE ATT&CK mapping."
        },
        {
            "img": "03_fraud_graph_intelligence.png",
            "title": "Page 3: Fraud-Ring Intelligence & Heterogeneous Graph Neural Network",
            "subtitle": "GraphSAGE GNN Inference · Interactive Entity Topology · Coordinated Syndicate Detection",
            "desc": "<b>Financial Fraud Defense:</b> Heterogeneous entity graph connects accounts, devices, cards, and IP addresses. Discovered syndicate clusters are scored via GraphSAGE GNN (92.4% risk score) with automatic member breakdown, transacted volume ($250,000.00), and synthetic data labeling."
        },
        {
            "img": "04_soar_automated_mitigation.png",
            "title": "Page 4: SOAR Autonomous Mitigation & Human-in-the-Loop Approvals",
            "subtitle": "Automated Low-Risk Containment · Analyst Approval Gate for Host Isolation & Account Freeze",
            "desc": "<b>Sandboxed Response Engine:</b> Separates autonomous perimeter actions (BLOCK_IP, MFA_REQUIRED) from high-impact actions requiring human analyst authorization (ISOLATE_HOST, FREEZE_ACCOUNT). Displays sub-millisecond execution latencies in isolated local state."
        },
        {
            "img": "05_ai_copilot_investigation_report.png",
            "title": "Page 5: AI Cybersecurity Copilot — Evidence-Bounded Incident Synthesis",
            "subtitle": "Deterministic Offline Template & LLM Adapter · Zero Hallucinations · Guardrail Verified",
            "desc": "<b>Analyst Assistant:</b> Generates structured investigation reports grounded strictly in verified telemetry facts. Clearly identifies the offline deterministic provider badge, summarizes observed evidence without inventing root causes, maps validated MITRE techniques, and generates actionable analyst checklists."
        },
        {
            "img": "06_architecture_and_scope.png",
            "title": "Page 6: AEGIS Prototype Architecture & Implementation Scope",
            "subtitle": "End-to-End Pipeline Specification · Clearly Differentiating Built, Simulated, and Roadmap Layers",
            "desc": "<b>System Architecture:</b> Comprehensive pipeline breakdown from event ingestion to analyst Copilot assistance. Highlights verified working components (BUILT), safe sandbox/synthetic modules (SIMULATED), and planned production enhancements (ROADMAP)."
        },
    ]
    
    target_img_width = page_width - 60  # 792 - 60 = 732 pt
    target_img_height = page_height - 150 # 612 - 150 = 462 pt
    
    for idx, pmeta in enumerate(pages_meta):
        # Header Box
        header_table_data = [
            [
                Paragraph(pmeta["title"], title_style),
                Paragraph(f"<b>AEGIS v0.3.0</b> | Slide {idx+1} of 6", ParagraphStyle("RAlign", parent=caption_style, alignment=2))
            ],
            [
                Paragraph(pmeta["subtitle"], subtitle_style),
                Paragraph("<b>ZÉPHYR 2026 AI Hackathon</b>", ParagraphStyle("RAlign2", parent=caption_style, alignment=2, textColor=colors.HexColor("#2563eb")))
            ]
        ]
        header_table = Table(header_table_data, colWidths=[target_img_width * 0.75, target_img_width * 0.25])
        header_table.setStyle(TableStyle([
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ('PADDING', (0,0), (-1,-1), 0),
            ('BOTTOMPADDING', (0,1), (-1,1), 4),
        ]))
        story.append(header_table)
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#cbd5e1"), spaceAfter=6, spaceBefore=2))
        
        # Image
        img_file = SCREENSHOTS_DIR / pmeta["img"]
        if img_file.exists():
            img_obj = Image(str(img_file), width=target_img_width, height=target_img_height)
            story.append(img_obj)
        else:
            story.append(Paragraph(f"[Missing Screenshot: {pmeta['img']}]", caption_style))
            
        story.append(Spacer(1, 4))
        # Description
        story.append(Paragraph(pmeta["desc"], caption_style))
        
        if idx < len(pages_meta) - 1:
            story.append(PageBreak())
            
    doc.build(story)
    print(f"--- Successfully compiled PDF: {PDF_PATH} ({len(pages_meta)} pages) ---")


def verify_generated_assets():
    """Verify all screenshots and PDF exist and meet quality constraints."""
    print("--- Verifying Round 2 Presentation Assets ---")
    expected_screenshots = [
        "01_aegis_soc_overview.png",
        "02_network_defense_investigation.png",
        "03_fraud_graph_intelligence.png",
        "04_soar_automated_mitigation.png",
        "05_ai_copilot_investigation_report.png",
        "06_architecture_and_scope.png",
    ]
    
    for s in expected_screenshots:
        p = SCREENSHOTS_DIR / s
        assert p.exists(), f"Screenshot {s} missing!"
        size_kb = p.stat().st_size / 1024.0
        print(f"✓ Screenshot {s} exists ({size_kb:.1f} KB)")
        assert size_kb > 10.0, f"Screenshot {s} is unexpectedly small ({size_kb:.1f} KB)"
        
    assert PDF_PATH.exists(), "PDF missing!"
    pdf_size_kb = PDF_PATH.stat().st_size / 1024.0
    print(f"✓ PDF Dossier exists at {PDF_PATH} ({pdf_size_kb:.1f} KB)")
    
    # Check PDF page count using pypdf
    from pypdf import PdfReader
    reader = PdfReader(str(PDF_PATH))
    num_pages = len(reader.pages)
    print(f"✓ PDF Page Count: {num_pages} pages")
    assert num_pages == 6, f"Expected 6 pages, got {num_pages}"


def cleanup_and_reset():
    """Reset sandbox demo state to clean pristine baseline."""
    print("--- Resetting sandbox to pristine baseline ---")
    DemoOrchestrator.get_instance().reset_demo()
    reset_all_backend_state()
    alerts = fetch_alerts()
    actions = fetch_mitigation_actions()
    print(f"Baseline Restored: {len(alerts)} alerts, {len(actions)} actions.")


if __name__ == "__main__":
    try:
        setup_demo_state()
        capture_screenshots()
        generate_architecture_diagram()
        build_pdf_dossier()
        verify_generated_assets()
        cleanup_and_reset()
        print("\n🎉 ALL ROUND 2 ASSETS GENERATED AND VERIFIED SUCCESSFULLY!")
    except Exception as e:
        print(f"\n❌ Error during generation: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
