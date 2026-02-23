import pandas as pd
from openpyxl import load_workbook
from openpyxl.styles import PatternFill, Font, Alignment, Border, Side
import os
from openpyxl.worksheet.table import Table, TableStyleInfo
from openpyxl.utils import get_column_letter
from openpyxl.drawing.image import Image
import matplotlib.pyplot as plt
import sys
import logging
import traceback
import re
import gc
from datetime import datetime

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('nesspresso_backend.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

def validate_nessus_format(df):
    """Validate that the DataFrame has required Nessus columns"""
    required_columns = ['Risk', 'Host', 'Name', 'Description', 'Solution']
    missing_columns = [col for col in required_columns if col not in df.columns]
    
    if missing_columns:
        logger.error(f"Missing required columns: {missing_columns}")
        return False, f"Missing required columns: {', '.join(missing_columns)}"
    
    # Treat None/empty/"None" Risk as 'Info'
    if 'Risk' in df.columns:
        df['Risk'] = df['Risk'].fillna('Info').replace(['', None, 'None'], 'Info')
    
    # Check for valid risk levels
    valid_risks = ['Critical', 'High', 'Medium', 'Low', 'Info']
    if 'Risk' in df.columns:
        invalid_risks = df[~df['Risk'].isin(valid_risks)]['Risk'].unique()
        if len(invalid_risks) > 0:
            logger.warning(f"Found invalid risk levels: {invalid_risks}")
    
    logger.info("File validation passed")
    return True, "Valid format"

def sanitize_filename(filename):
    """Sanitize filename to prevent path traversal attacks"""
    # Remove any path components
    filename = os.path.basename(filename)
    # Remove special characters
    filename = re.sub(r'[<>:"/\\|?*]', '_', filename)
    return filename

# Read data from an Excel file
def read_excel_file(file_path, sheet_name=0):
    try:
        logger.info(f"Reading Excel file: {file_path}")
        data = pd.read_excel(file_path, sheet_name=sheet_name)
        
        if 'Plugin ID' not in data.columns:
            data['Plugin ID'] = None
            logger.info("Added missing 'Plugin ID' column")
        
        # Ensure CVSS column exists (fill with None if missing)
        if 'CVSS v2.0 Base Score' not in data.columns:
            data['CVSS v2.0 Base Score'] = None
            logger.info("Added missing 'CVSS v2.0 Base Score' column")
            
        # Validate format
        is_valid, message = validate_nessus_format(data)
        if not is_valid:
            logger.error(f"File validation failed: {message}")
            raise ValueError(f"Invalid Nessus file format: {message}")
            
        logger.info(f"Successfully read file with {len(data)} rows and {len(data.columns)} columns")
        return data
        
    except Exception as e:
        logger.error(f"Error reading the Excel file: {e}")
        raise


def resource_path(relative_path):
    try:
        base_path = sys._MEIPASS
    except AttributeError:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)

def vulnDf(df):
    """Filter DataFrame for vulnerability data"""
    values_to_keep = ['Critical', 'High', 'Medium', 'Low','Info']
    filtered_df = df[df['Risk'].isin(values_to_keep)]
    logger.info(f"Filtered {len(filtered_df)} vulnerability records from {len(df)} total records")
    return filtered_df

def essentialDf(df):
    """Extract essential columns from DataFrame"""
    try:
        column_name = 'Plugin Output'
        if column_name in df.columns:
            col_index = df.columns.get_loc(column_name)
            essential_columns = df.columns[:col_index + 1].tolist()
        else:
            essential_columns = df.columns.tolist()
            logger.warning("Plugin Output column not found, using all available columns")
        
        if 'Plugin ID' in df.columns and 'Plugin ID' not in essential_columns:
            essential_columns.append('Plugin ID')
        # Ensure CVSS column is included
        if 'CVSS v2.0 Base Score' in df.columns and 'CVSS v2.0 Base Score' not in essential_columns:
            essential_columns.append('CVSS v2.0 Base Score')
        
        logger.info(f"Selected {len(essential_columns)} essential columns")
        return df[essential_columns]
    except Exception as e:
        logger.error(f"Error extracting essential columns: {e}")
        return df

def classifiedDf(grouped_df):
    """Classify DataFrame by host"""
    host_groups = {}
    for _, group in grouped_df:
        unique_pairs = group[['Solution', 'Name']].drop_duplicates()
        for _, pair in unique_pairs.iterrows():
            matched_group = group[(group['Solution'] == pair['Solution']) & (group['Name'] == pair['Name'])]
            for host, host_group in matched_group.groupby('Host'):
                if host not in host_groups:
                    host_groups[host] = []
                host_groups[host].append(host_group)
    
    logger.info(f"Classified data for {len(host_groups)} hosts")
    return host_groups
def removeRedundancy(data_dict):
    updated_dict = {}
    for host, dfs in data_dict.items():
        cleaned_dfs = []
        for df in dfs:
            cleaned_df = df.drop_duplicates(subset=['Name', 'Solution', 'Plugin ID']).copy()
            cve_list = df['CVE'].dropna().tolist()
            if len(cve_list) == 0:
                cleaned_df['CVE'] = "Not Applicable"
            elif all(isinstance(cve, str) for cve in cve_list):
                cleaned_df['CVE'] = ', '.join(cve_list)
            cleaned_dfs.append(cleaned_df)
        updated_dict[host] = cleaned_dfs
    return updated_dict


def columnArrangement(df, report_type):
    if 'See Also' in df.columns:
        df = df.rename(columns={'See Also': 'Reference'})

    risk_order = {'Critical': 1, 'High': 2, 'Medium': 3, 'Low': 4}
    if 'Risk' in df.columns:
        df['Risk_Order'] = df['Risk'].map(risk_order)

    df = df.sort_values(by=['Host', 'Risk_Order'], ascending=[True, True])
    if 'Risk_Order' in df.columns:
        df = df.drop(columns=['Risk_Order'])

    df.insert(0, 'Sr No', range(1, len(df) + 1))

    status_value = 'Open' if report_type == 'Open Status Report' else 'Closed'
    if 'Status' not in df.columns:
        df['Status'] = status_value
    df.insert(2, 'Status', df.pop('Status'))

    if 'Quick Solution' not in df.columns:
        df.insert(7, 'Quick Solution', None)

    # Add CVSS column if not present
    if 'CVSS v2.0 Base Score' not in df.columns:
        df['CVSS v2.0 Base Score'] = None

    desired_columns = [
        'Sr No', 'Risk', 'Status', 'Host', 'Name', 'Description',
        'Solution', 'Quick Solution', 'CVE', 'CVSS v2.0 Base Score', 'Port', 'Reference',
        'Plugin ID', 'Plugin Output'
    ]
    return df[[col for col in desired_columns if col in df.columns]]

def coverPage(path):
    from openpyxl import load_workbook
    from openpyxl.styles import Font, Alignment, Border, Side
    from openpyxl.utils import get_column_letter
    from openpyxl.drawing.image import Image
    import os
    import sys

    def resource_path(relative_path):
        try:
            base_path = sys._MEIPASS
        except AttributeError:
            base_path = os.path.abspath(".")
        return os.path.join(base_path, relative_path)

    workbook = load_workbook(path)

    # Create and rename sheets
    sheet = workbook.create_sheet(title="CoverPage")
    workbook._sheets.insert(0, workbook._sheets.pop(-1))
    workbook.worksheets[1].title = "Vulnerabilities Details"
    workbook.create_sheet(title="Summary").sheet_view.showGridLines = False
    workbook.create_sheet(title="Overview").sheet_view.showGridLines = False
    workbook.create_sheet(title="Graph").sheet_view.showGridLines = False

    sheet.sheet_view.showGridLines = False

    # Title Area
    sheet.merge_cells('D1:Q8')
    cell = sheet['D1']
    cell.value = "Infrastructure Security\nAssessment Report"
    cell.font = Font(size=48, color="002060", bold=True)
    cell.alignment = Alignment(horizontal='center', vertical='center', wrap_text=True)

    # Banner Image
    img = Image(resource_path("Banner.jpg"))
    img.width = 350
    img.height = 130
    img.anchor = 'D3'
    sheet.add_image(img)

    # Utility: Table Creator
    def create_table(ws, start_cell, data, table_name, col_widths):
        start_row = ws[start_cell].row
        start_col = ws[start_cell].column

        thin_border = Border(left=Side(style='thin'), right=Side(style='thin'),
                             top=Side(style='thin'), bottom=Side(style='thin'))

        # Merge header
        merge_start = ws.cell(row=start_row, column=start_col).coordinate
        merge_end = ws.cell(row=start_row, column=start_col + 1).coordinate
        ws.merge_cells(f"{merge_start}:{merge_end}")

        ws[merge_start].value = table_name
        ws[merge_start].alignment = Alignment(horizontal='center')
        ws[merge_start].font = Font(bold=True, size=13)
        ws[merge_start].border = thin_border
        ws[merge_end].border = thin_border

        # Set column widths
        for col, width in zip(range(start_col, start_col + 2), col_widths):
            col_letter = get_column_letter(col)
            ws.column_dimensions[col_letter].width = width

        # Populate table
        for i, row_data in enumerate(data):
            for j, val in enumerate(row_data):
                cell = ws.cell(row=start_row + i + 1, column=start_col + j, value=val)
                cell.border = thin_border
                cell.alignment = Alignment(wrap_text=True, horizontal='left', vertical='top')

    # Default values
    default_address = "427, The Boulevard, Near Pratham Circle, Green City Road, Pal, Adajan, Surat – 395009"

    # Table data
    data_authority = [
        ["Company", ""],
        ["Document Title", ""],
        ["Scope", ""],
        ["Assessment Date", ""],
        ["Classification", "Confidential"],
        ["Document", "Deliverable"],
        ["Address", default_address]
    ]

    data_submission = [
        ["Date", ""],
        ["Submitted To", ""],
        ["Designation", ""],
        ["Address", ""],
        ["Contact No", ""],
        ["Email Add", ""]
    ]

    data_submitted_by = [
        ["Date", ""],
        ["Submitted By", "Dhaval Soni"],
        ["Designation", "Director"],
        ["Address", default_address],
        ["Contact No", "9898515956"],
        ["Email Add", "dhaval.soni@infoeshield.com"]
    ]

    data_prepared_by = [
        ["Date", ""],
        ["Prepared By", ""],
        ["Designation", ""],
        ["Address", default_address],
        ["Contact No", ""],
        ["Email Add", ""]
    ]

    # Table placements
    create_table(sheet, "D12", data_authority, "Document Authority", [18, 50])
    create_table(sheet, "I12", data_submission, "Document Submission", [18, 50])
    create_table(sheet, "D25", data_prepared_by, "Document Prepared By", [18, 50])
    create_table(sheet, "I25", data_submitted_by, "Document Submitted By", [18, 50])

    workbook.save(path)

def create_bar_chart(df, file_path):
    """
    Creates a bar chart for risk levels and overlays a line graph showing cumulative risk counts.
    Saves the graph as an image and inserts it into the "Graph" sheet of the Excel file.
    """
    import matplotlib.pyplot as plt
    import numpy as np

    # Count occurrences of each risk level
    risk_counts = df['Risk'].value_counts().reindex(['Critical', 'High', 'Medium', 'Low'], fill_value=0)

    # Define colors matching the report
    colors = {
        'Critical': '#C00000',  # Red
        'High': '#FF0000',      # Orange
        'Medium': '#FFC000',    # Yellow
        'Low': '#00B050',       # Green
        'Info': '0070C0'       # Blue
    }

    # Create a figure and axis
    fig, ax1 = plt.subplots(figsize=(8, 5))

    # Bar chart for risk counts
    bars = ax1.bar(risk_counts.index, risk_counts.values, color=[colors[risk] for risk in risk_counts.index], label='Count')

    # Add labels to bars
    for bar in bars:
        yval = bar.get_height()
        ax1.text(bar.get_x() + bar.get_width()/2, yval + 1, int(yval), ha='center', fontsize=10, fontweight='bold')

    # Line graph for cumulative count
    ax2 = ax1.twinx()
    cumulative_counts = np.cumsum(risk_counts.values)
    ax2.plot(risk_counts.index, cumulative_counts, marker='o', linestyle='-', color='blue', linewidth=2, label='Cumulative Count')

    # Labels and title
    ax1.set_xlabel("Risk Level")
    ax1.set_ylabel("Number of Occurrences", color='black')
    ax2.set_ylabel("Cumulative Count", color='blue')
    plt.title("Vulnerabilities by Risk Level")

    # Show grid and legends
    ax1.grid(axis='y', linestyle='--', alpha=0.7)
    ax1.legend(loc="upper left")
    ax2.legend(loc="upper right")

    # Save chart as an image
    chart_path = os.path.join(os.path.dirname(file_path), "risk_chart.png")
    plt.savefig(chart_path, bbox_inches='tight')
    plt.close()

    # Load workbook and insert image into "Graph" sheet
    workbook = load_workbook(file_path)
    sheet = workbook["Graph"]

    img = Image(chart_path)
    img.anchor = 'B3'  # Position in the sheet

    sheet.add_image(img)
    workbook.save(file_path)

    print("✅ Bar + Line graph added to the 'Graph' sheet successfully.")
    

def style_excel(file_path, report_type):
    workbook = load_workbook(file_path)
    worksheet = workbook.active
    worksheet.freeze_panes = 'A2'
    status_fill = PatternFill(start_color="C00000" if report_type == "Open Status Report" else "00B050", fill_type="solid")
    for i, row in enumerate(worksheet.iter_rows(min_row=2, max_col=worksheet.max_column), start=2):
        for cell in row:
            cell.alignment = Alignment(wrap_text=True, horizontal='left', vertical='top')
            cell.border = Border(left=Side(style='thin'), right=Side(style='thin'), top=Side(style='thin'), bottom=Side(style='thin'))
        worksheet.cell(row=i, column=3).fill = status_fill
    for col in worksheet.columns:
        max_length = max(len(str(cell.value)) if cell.value else 0 for cell in col)
        worksheet.column_dimensions[get_column_letter(col[0].column)].width = max_length + 2
    header_font = Font(bold=True, size=12, color="FFFFFF")
    header_fill = PatternFill(start_color="002060", fill_type="solid")
    for cell in worksheet[1]:
        cell.font = header_font
        cell.fill = header_fill
    workbook.save(file_path)


def editExcelFile(new_file_path, report_type):
    df = pd.read_excel(new_file_path)
    df = columnArrangement(df, report_type)
    df.to_excel(new_file_path, index=False)

    risk_colors = {
        'Critical': 'C00000',
        'High': 'FF0000',
        'Medium': 'FFC000',
        'Low': '00B050',
        'Info': '0070C0'
    }

    thin_border = Border(
        left=Side(style='thin'),
        right=Side(style='thin'),
        top=Side(style='thin'),
        bottom=Side(style='thin')
    )

    workbook = load_workbook(new_file_path)
    worksheet = workbook.active
    worksheet.freeze_panes = 'A2'

    headers = [cell.value for cell in worksheet[1]]
    status_col_index = headers.index("Status") + 1

    # Set fill color based on report_type
    status_fill = PatternFill(start_color="C00000" if report_type == "Open Status Report" else "00B050", fill_type="solid")

    for row in range(2, worksheet.max_row + 1):
        cell = worksheet.cell(row=row, column=status_col_index)
        cell.fill = status_fill

    # Remove hyperlinks
    last_column = worksheet.max_column
    for row in worksheet.iter_rows(min_row=2, min_col=last_column, max_col=last_column):
        for cell in row:
            if isinstance(cell.value, str):
                cell.hyperlink = None
                cell.value = str(cell.value)

    header_font = Font(bold=True, size=13, color="FFFFFF")
    header_fill = PatternFill(start_color="002060", end_color="002060", fill_type="solid")
    for cell in worksheet[1]:
        cell.font = header_font
        cell.fill = header_fill
        cell.border = thin_border

    column_widths = {
        'A': 7, 'B': 9, 'C': 13, 'D': 40, 'E': 40,
        'F': 40, 'G': 40, 'H': 32, 'I': 10, 'J': 40,
        'K': 40, 'L': 32, 'M': 32 
    }
    for col, width in column_widths.items():
        worksheet.column_dimensions[col].width = width

    for row_num in range(1, worksheet.max_row + 1):
        worksheet.row_dimensions[row_num].height = 35

    for row in worksheet.iter_rows(min_row=2, max_row=worksheet.max_row):
        for cell in row:
            cell.alignment = Alignment(wrap_text=True, horizontal='left', vertical='top')
            cell.border = thin_border

    for row in worksheet.iter_rows(min_row=2, max_row=worksheet.max_row, min_col=2, max_col=2):
        cell = row[0]
        risk_value = cell.value
        if risk_value in risk_colors:
            fill = PatternFill(start_color=risk_colors[risk_value], end_color=risk_colors[risk_value], fill_type="solid")
            cell.fill = fill

    workbook.save(new_file_path)
    coverPage(new_file_path)



def csv_to_excel(csv_file_path):
    excel_file_path = os.path.splitext(csv_file_path)[0] + '.xlsx'
    pd.read_csv(csv_file_path).to_excel(excel_file_path, index=False)
    return excel_file_path


def main(file_path, report_type):
    # Convert CSV to Excel if needed
    if file_path.lower().endswith('.csv'):
        file_path = csv_to_excel(file_path)    

    # Read the input Excel sheet
    sheet_name = 0
    df = read_excel_file(file_path, sheet_name)
    
    if df is None:
        print("❌ Failed to read the Excel file.")
        return None

    # Clean unnecessary columns
    essential_df = essentialDf(df)

    # Convert None/empty/'None' to 'Info' BEFORE filtering
    if 'Risk' in essential_df.columns:
        essential_df['Risk'] = essential_df['Risk'].fillna('Info').replace(['', None, 'None'], 'Info')

    # Filter for valid risk levels
    vulnerabilities_df = vulnDf(essential_df)

    # Group by Solution and Name
    group_by_column = ['Solution', 'Name']
    grouped = vulnerabilities_df.groupby(group_by_column)

    # Classify and deduplicate
    new_groups = classifiedDf(grouped)
    Final_data = removeRedundancy(new_groups)

    # Build output file path
    directory, file_name = os.path.split(file_path)
    base_name, ext = os.path.splitext(file_name)
    base_name = base_name + "_converted" + ext
    new_file_path = os.path.join(directory, base_name)

    # Collect all processed DataFrames
    all_data = []
    for host, dfs in Final_data.items():
        combined_df = pd.concat(dfs, ignore_index=True)
        all_data.append(combined_df)

    final_df = pd.concat(all_data, ignore_index=True)

    # Apply Status based on report type
    if report_type == "Open Status Report":
        final_df['Status'] = 'Open'
    elif report_type == "Closed Status Report":
        final_df['Status'] = 'Closed'
    else:
        final_df['Status'] = 'Open'  # Default fallback

    # Ensure all None/empty/'None' in Risk are replaced with 'Info' before saving
    if 'Risk' in final_df.columns:
        final_df['Risk'] = final_df['Risk'].fillna('Info').replace(['', None, 'None'], 'Info')

    # Save to Excel
    final_df.to_excel(new_file_path, index=False, sheet_name='All_Hosts')

    # Apply formatting and generate chart/cover
    editExcelFile(new_file_path, report_type)
    create_bar_chart(final_df, new_file_path)

    return new_file_path
