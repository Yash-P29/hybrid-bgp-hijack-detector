import os
import re
from docx import Document
from docx.shared import Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

def add_hyperlink(paragraph, text, url):
    """
    A function that places a hyperlink within a paragraph object.

    :param paragraph: The paragraph we are adding the hyperlink to.
    :param text: The text displayed for the hyperlink.
    :param url: The target URL.
    :return: The hyperlink object.
    """
    # This gets access to the document.xml.rels file and gets a new relation id value
    part = paragraph.part
    r_id = part.relate_to(url, 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink', is_external=True)

    # Create the w:hyperlink tag and add needed values
    hyperlink = OxmlElement('w:hyperlink')
    hyperlink.set(qn('r:id'), r_id, )

    # Create a w:r element and a new w:rPr element
    new_run = OxmlElement('w:r')
    rPr = OxmlElement('w:rPr')

    # Join all the xml elements together add the text and the font to the link
    new_run.append(rPr)
    new_run.append(OxmlElement('w:t'))
    new_run.attrib[qn('w:val')] = text
    hyperlink.append(new_run)

    paragraph._p.append(hyperlink)

    return hyperlink

def process_text(paragraph, text):
    """Process bold, italic, and inline code in text."""
    # Handle bold and italic
    # This is a simplified version - it won't handle nested tags perfectly but should work for most cases
    parts = re.split(r'(\*\*.*?\*\*|\*.*?\*|`.*?`)', text)
    for part in parts:
        if part.startswith('**') and part.endswith('**'):
            run = paragraph.add_run(part[2:-2])
            run.bold = True
        elif part.startswith('*') and part.endswith('*'):
            run = paragraph.add_run(part[1:-1])
            run.italic = True
        elif part.startswith('`') and part.endswith('`'):
            run = paragraph.add_run(part[1:-1])
            run.font.name = 'Courier New'
        else:
            paragraph.add_run(part)

def parse_markdown(md_file, docx_file):
    doc = Document()
    
    # Set default font
    style = doc.styles['Normal']
    font = style.font
    font.name = 'Calibri'
    font.size = Pt(11)

    with open(md_file, 'r', encoding='utf-8') as f:
        lines = f.readlines()

    in_code_block = False
    code_content = []
    in_table = False
    table_data = []

    i = 0
    while i < len(lines):
        line = lines[i].strip('\n')
        
        # Code Block
        if line.startswith('```'):
            if not in_code_block:
                in_code_block = True
                code_content = []
            else:
                in_code_block = False
                p = doc.add_paragraph()
                p.style = doc.styles['No Spacing']
                run = p.add_run('\n'.join(code_content))
                run.font.name = 'Courier New'
                run.font.size = Pt(9)
                # Add a light gray background/border effect if possible, but keep it simple
            i += 1
            continue

        if in_code_block:
            code_content.append(line)
            i += 1
            continue

        # Table
        if '|' in line and (i + 1 < len(lines) and '---' in lines[i+1]):
            in_table = True
            table_data = []
            # Parse header
            table_data.append([c.strip() for c in line.split('|') if c.strip() or (line.startswith('|') and line.endswith('|'))])
            # Skip separator
            i += 2
            # Parse rows
            while i < len(lines) and '|' in lines[i]:
                row = [c.strip() for c in lines[i].split('|')]
                # Clean up empty strings at start/end if the row was | a | b |
                if row[0] == '': row = row[1:]
                if row[-1] == '': row = row[:-1]
                table_data.append(row)
                i += 1
            
            # Create table in doc
            if table_data:
                rows = len(table_data)
                cols = len(table_data[0])
                table = doc.add_table(rows=rows, cols=cols)
                table.style = 'Table Grid'
                for r_idx, row_data in enumerate(table_data):
                    for c_idx, cell_data in enumerate(row_data):
                        if c_idx < cols:
                            cell = table.cell(r_idx, c_idx)
                            process_text(cell.paragraphs[0], cell_data)
            in_table = False
            continue

        # Headers
        header_match = re.match(r'^(#{1,6})\s+(.*)', line)
        if header_match:
            level = len(header_match.group(1))
            title = header_match.group(2)
            doc.add_heading(title, level=level)
            i += 1
            continue

        # Horizontal Rule
        if re.match(r'^\s*---+\s*$', line):
            # docx doesn't have a simple HR, but we can add a border to a paragraph
            p = doc.add_paragraph()
            p_xml = p._p
            pPr = p_xml.get_or_add_pPr()
            pBdr = OxmlElement('w:pBdr')
            bottom = OxmlElement('w:bottom')
            bottom.set(qn('w:val'), 'single')
            bottom.set(qn('w:sz'), '6')
            bottom.set(qn('w:space'), '1')
            bottom.set(qn('w:color'), 'auto')
            pBdr.append(bottom)
            pPr.append(pBdr)
            i += 1
            continue

        # Lists
        bullet_match = re.match(r'^\s*[\*\-\+]\s+(.*)', line)
        if bullet_match:
            p = doc.add_paragraph(style='List Bullet')
            process_text(p, bullet_match.group(1))
            i += 1
            continue

        num_list_match = re.match(r'^\s*\d+\.\s+(.*)', line)
        if num_list_match:
            p = doc.add_paragraph(style='List Number')
            process_text(p, num_list_match.group(1))
            i += 1
            continue

        # Checkboxes (Task Lists)
        task_match = re.match(r'^\s*[\*\-\+]\s+\[([ xX/])\]\s+(.*)', line)
        if task_match:
            state = task_match.group(1)
            text = task_match.group(2)
            box = "☑" if state in ('x', 'X') else "☐"
            if state == '/': box = "◪" # Partial
            p = doc.add_paragraph(style='List Bullet')
            run = p.add_run(box + " ")
            process_text(p, text)
            i += 1
            continue

        # Blockquote
        if line.startswith('>'):
            p = doc.add_paragraph()
            p.style = doc.styles['Quote'] if 'Quote' in doc.styles else 'Normal'
            process_text(p, line.lstrip('> ').strip())
            i += 1
            continue

        # Images (Markdown syntax: ![alt](url))
        img_match = re.match(r'!\[(.*?)\]\((.*?)\)', line)
        if img_match:
            # We skip images for now as we don't know if they are local or reachable
            # But we can add a placeholder
            doc.add_paragraph(f"[Image: {img_match.group(1)} - {img_match.group(2)}]", style='Caption')
            i += 1
            continue

        # Empty lines
        if not line.strip():
            # doc.add_paragraph()
            i += 1
            continue

        # Normal Paragraph
        p = doc.add_paragraph()
        process_text(p, line.strip())
        i += 1

    doc.save(docx_file)
    print(f"Successfully saved {docx_file}")

if __name__ == "__main__":
    parse_markdown('SYSTEM_DOCUMENTATION.md', 'report.docx')
