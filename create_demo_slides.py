from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)

NAVY = RGBColor(7, 17, 31)
SLATE = RGBColor(30, 41, 59)
CYAN = RGBColor(34, 211, 238)
WHITE = RGBColor(241, 245, 249)
MUTED = RGBColor(148, 163, 184)
GREEN = RGBColor(52, 211, 153)
RED = RGBColor(248, 113, 113)


def base(title, subtitle=None):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    bg = slide.background.fill
    bg.solid()
    bg.fore_color.rgb = NAVY

    box = slide.shapes.add_textbox(Inches(0.7), Inches(0.45), Inches(12), Inches(0.7))
    p = box.text_frame.paragraphs[0]
    p.text = title
    p.font.size = Pt(28)
    p.font.bold = True
    p.font.color.rgb = WHITE

    if subtitle:
        s = slide.shapes.add_textbox(Inches(0.72), Inches(1.12), Inches(11.8), Inches(0.42))
        p = s.text_frame.paragraphs[0]
        p.text = subtitle
        p.font.size = Pt(13)
        p.font.color.rgb = MUTED
    return slide


def textbox(slide, x, y, w, h, text, size=18, color=WHITE, font="Aptos", bold=False):
    shape = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = shape.text_frame
    tf.word_wrap = True
    for i, line in enumerate(str(text).split("\n")):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.text = line
        p.font.name = font
        p.font.size = Pt(size)
        p.font.color.rgb = color
        p.font.bold = bold
        p.space_after = Pt(5)
    return shape


def card(slide, x, y, w, h, title, body, body_size=13, accent=CYAN):
    if not isinstance(body_size, (int, float)):
        accent = body_size
        body_size = 13
    if not isinstance(accent, RGBColor):
        accent = CYAN
    shape = slide.shapes.add_shape(1, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.fill.solid()
    shape.fill.fore_color.rgb = SLATE
    shape.line.color.rgb = accent
    textbox(slide, x + 0.25, y + 0.18, w - 0.5, 0.4, title, 14, accent, bold=True)
    textbox(slide, x + 0.25, y + 0.65, w - 0.5, h - 0.8, body, body_size, WHITE)


# 1
slide = base("Security Detection DSL", "Owynn Brown · CS415 Senior Final Project")
textbox(slide, 0.72, 2.0, 10.8, 1.5,
        "From Natural-Language Intent to a Validated Detection AST",
        34, WHITE, bold=True)
textbox(slide, 0.72, 3.65, 10.5, 1.0,
        "Live grammar · lexer · recursive-descent parser · syntax diagnostics",
        19, CYAN)
textbox(slide, 0.72, 6.72, 11.8, 0.35,
        "November 30, 2026", 12, MUTED)

# 2
slide = base("The Detection DSL", "Small, readable, and restricted to agreed backend capabilities")
card(slide, 0.7, 1.7, 11.95, 1.2, "Core grammar",
     'rule ::= "alert" "on" event_id "count" comparison integer "within" time_window ["from" source] EOF', 14)
card(slide, 0.7, 3.15, 3.7, 2.55, "Event identifiers",
     "ssh_failed_login\nnetwork_connection\nprocess_creation\nfile_access", 18)
card(slide, 4.82, 3.15, 3.7, 2.55, "Comparison operators",
     ">  >=  <  <=  =  !=", 18)
card(slide, 8.94, 3.15, 3.7, 2.55, "Time units & sources",
     "ms · s · m · h · d\nexternal_ip · internal_ip", 18)

# 3
slide = base("Frontend Pipeline", "Syntax is handled before semantic analysis")
steps = [
    ("1", "Lexer", "Text → tokens"),
    ("2", "Parser", "Tokens → AST"),
    ("3", "Semantic", "AST → backend validation"),
    ("4", "Compiler", "Rule → Sigma YAML"),
]
for i, (n, title, detail) in enumerate(steps):
    x = 0.7 + i * 3.1
    card(slide, x, 2.2, 2.55, 2.3, f"{n}  {title}", detail, CYAN)
textbox(slide, 0.7, 5.35, 11.9, 0.8,
        "The parser deliberately does not perform semantic validation. Rakesh’s backend owns event, field, operator, and threshold validation.",
        16, MUTED)

# 4
slide = base("Accepted Live Parse", "Input 1 of 2")
textbox(slide, 0.72, 1.55, 11.8, 0.75,
        "alert on ssh_failed_login count > 5 within 60s from external_ip",
        21, CYAN, font="Courier New")
card(slide, 0.72, 2.55, 5.75, 3.55, "Lexer result",
     "KEYWORD alert\nKEYWORD on\nIDENTIFIER ssh_failed_login\nKEYWORD count\nOP >\nNUMBER 5\nKEYWORD within\nTIME (60, s)\nKEYWORD from\nIDENTIFIER external_ip\nEOF", 13)
card(slide, 6.86, 2.55, 5.75, 3.55, "Parser result — AST",
     '{\n  "event_type": "authentication",\n  "conditions": [\n    {"field":"Status","operator":"eq","value":"failure"},\n    {"field":"SourceIp","operator":"cidr",\n     "value":"0.0.0.0/0"}\n  ],\n  "threshold":{"count":5,"window_seconds":60}\n}', 12, GREEN)
textbox(slide, 0.72, 6.46, 11.8, 0.4, "Result: VALID · AST generated successfully", 16, GREEN, bold=True)

# 5
slide = base("Rejected Live Parse", "Input 2 of 2")
textbox(slide, 0.72, 1.55, 11.8, 0.75,
        "alert on ssh_failed_login count 5 within 60s from external_ip",
        21, RED, font="Courier New")
card(slide, 0.72, 2.55, 5.75, 3.55, "Lexer result",
     "KEYWORD alert\nKEYWORD on\nIDENTIFIER ssh_failed_login\nKEYWORD count\nNUMBER 5   ← missing operator\nKEYWORD within\nTIME (60, s)\nKEYWORD from\nIDENTIFIER external_ip", 13)
card(slide, 6.86, 2.55, 5.75, 3.55, "Parser diagnostic",
     "ParseError\nExpected 'OP', found 5\nPosition: 32", 22, RED)
textbox(slide, 0.72, 6.46, 11.8, 0.4,
        "Meaning: the grammar requires a comparison operator after count", 16, RED, bold=True)

# 6
slide = base("Additional Parser Diagnostics", "The parser reports the location and kind of syntax failure")
card(slide, 0.72, 1.7, 3.85, 4.1, "Missing token",
     "Found: 5\nExpected: comparison operator\nExample: count > 5", 16)
card(slide, 4.74, 1.7, 3.85, 4.1, "Unsupported event",
     "Unknown event identifier\nExample: unknown_event", 16)
card(slide, 8.76, 1.7, 3.85, 4.1, "Unexpected input",
     "Trailing or unrecognized token\nExample: extra wording", 16)
textbox(slide, 0.72, 6.25, 11.8, 0.45,
        "Diagnostics are meaningful for the presentation and integrate with the React validation panel.",
        14, MUTED)

# 7
slide = base("Live Demonstration Plan", "Three short checks")
card(slide, 0.72, 1.7, 3.85, 3.7, "1 · Accepted run",
     "Enter the SSH rule\nValidate syntax\nShow generated AST", 18, GREEN)
card(slide, 4.74, 1.7, 3.85, 3.7, "2 · Rejected run",
     "Remove the > operator\nShow parse position\nExplain the diagnostic", 18, RED)
card(slide, 8.76, 1.7, 3.85, 3.7, "3 · Compile run",
     "Submit valid AST\nShow Sigma YAML\nRun sample simulation", 18, CYAN)
textbox(slide, 0.72, 6.15, 11.8, 0.55,
        "Suggested terminal command: python -c \"from backend.parser import parse_rule; print(parse_rule('...').to_dict())\"",
        13, MUTED, font="Courier New")

# 8
slide = base("Implementation Status", "What is complete and what remains")
card(slide, 0.72, 1.7, 5.75, 4.2, "Completed",
     "Dependency-free lexer\nRecursive-descent parser\nDataclass AST\nValid/invalid grammar tests\nFastAPI DSL endpoints\nReact editor and YAML display\nMain branch publication", 17, GREEN)
card(slide, 6.86, 1.7, 5.75, 4.2, "Next for demo/team",
     "Gemini prompt endpoint integration\nLog upload if backend adds support\nFrontend test automation\nResolve backend AST interface jointly", 17, CYAN)
textbox(slide, 0.72, 6.45, 11.8, 0.4,
        "Repository: KeshKesh10/security-rule-compiler · Branch: main", 13, MUTED)

prs.save("/Users/owynnbrown/Documents/GitHub/security-rule-compiler/CS415_DSL_Live_Demo.pptx")
print("Created CS415_DSL_Live_Demo.pptx")
