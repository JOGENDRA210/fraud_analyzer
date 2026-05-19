"""OpenPyXL report generation and AES ZIP encryption."""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.chart import BarChart, Reference
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from fraud_analyzer.config.config import (
    HIGH_COLOR,
    LOW_COLOR,
    MEDIUM_COLOR,
    NAVY,
    OUTPUT_DIR,
    REPORT_COLUMNS,
    REPORT_SHEETS,
)
from fraud_analyzer.security.encryptor import create_report_password
from fraud_analyzer.security.input_validator import prevent_formula_injection, safe_output_path

try:
    import pyzipper
except ImportError:  # pragma: no cover - dependency setup guard
    pyzipper = None


class ExcelReportGenerator:
    """Build a formatted 11-sheet report and encrypt it in an AES ZIP."""

    def __init__(self, output_dir: Path = OUTPUT_DIR) -> None:
        """Create the generator."""
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(
        self,
        complaints: list[dict[str, Any]],
        officer: dict[str, Any],
        date_from: str,
        date_to: str,
    ) -> dict[str, str]:
        """Generate and encrypt a report, returning file metadata."""
        timestamp = datetime.now().strftime("%d%m%Y_%H%M%S")
        workbook_name = f"FraudReport_{timestamp}.xlsx"
        zip_name = f"FraudReport_{timestamp}.zip"
        workbook_path = safe_output_path(self.output_dir, workbook_name)
        zip_path = safe_output_path(self.output_dir, zip_name)
        wb = Workbook()
        default = wb.active
        default.title = REPORT_SHEETS[0]
        self._dashboard(default, complaints, officer, date_from, date_to)
        for sheet_name in REPORT_SHEETS[1:]:
            ws = wb.create_sheet(sheet_name)
            self._data_sheet(ws, self._filter_for_sheet(complaints, sheet_name))
            ws.sheet_properties.tabColor = "FFFF0000" if sheet_name in {"Account Frozen Cases", "SIM Blocked Cases"} else "FF1F3864"
        wb.save(workbook_path)
        password = create_report_password()
        self._encrypt_xlsx(workbook_path, zip_path, password)
        file_hash = hashlib.sha256(zip_path.read_bytes()).hexdigest()
        workbook_path.unlink(missing_ok=True)
        return {"file_name": zip_path.name, "file_path": str(zip_path), "password": password, "file_hash": file_hash}

    def generate_live_workbook(
        self,
        complaints: list[dict[str, Any]],
        officer: dict[str, Any],
        workbook_name: str = "LiveFraudComplaints.xlsx",
    ) -> dict[str, str]:
        """Refresh the local live workbook from database complaints."""
        workbook_path = safe_output_path(self.output_dir, workbook_name)
        wb = Workbook()
        default = wb.active
        default.title = REPORT_SHEETS[0]
        self._dashboard(default, complaints, officer, "All stored", "Current")
        for sheet_name in REPORT_SHEETS[1:]:
            ws = wb.create_sheet(sheet_name)
            self._data_sheet(ws, self._filter_for_sheet(complaints, sheet_name))
            ws.sheet_properties.tabColor = "FFFF0000" if sheet_name in {"Account Frozen Cases", "SIM Blocked Cases"} else "FF1F3864"
        wb.save(workbook_path)
        file_hash = hashlib.sha256(workbook_path.read_bytes()).hexdigest()
        return {"file_name": workbook_path.name, "file_path": str(workbook_path), "file_hash": file_hash}

    def _dashboard(
        self,
        ws: Any,
        complaints: list[dict[str, Any]],
        officer: dict[str, Any],
        date_from: str,
        date_to: str,
    ) -> None:
        """Create the dashboard sheet."""
        ws.sheet_properties.tabColor = "FF1F3864"
        ws["A1"] = f"Cyber Crime Complaint Report - Generated on {datetime.now():%d-%m-%Y %H:%M:%S}"
        ws["A1"].font = Font(name="Arial", size=16, bold=True, color="1F3864")
        rows = [
            ("Officer Name", officer.get("full_name", "")),
            ("Officer ID", officer.get("officer_id", "")),
            ("Station", officer.get("station", "")),
            ("Scan Date Range", f"{date_from} to {date_to}"),
        ]
        for idx, row in enumerate(rows, start=3):
            ws.cell(idx, 1, row[0])
            ws.cell(idx, 2, prevent_formula_injection(row[1]))
        counts = Counter()
        high_counts = Counter()
        amounts = defaultdict(float)
        for complaint in complaints:
            for fraud_type in _types(complaint):
                counts[fraud_type] += 1
                high_counts[fraud_type] += 1 if complaint.get("severity") == "High" else 0
                amounts[fraud_type] += float(complaint.get("amount_lost") or 0)
        start = 9
        headers = ["Fraud Category", "Total Complaints", "High Severity Count", "Total Amount Lost"]
        for col, value in enumerate(headers, start=1):
            cell = ws.cell(start, col, value)
            cell.fill = PatternFill("solid", fgColor=NAVY)
            cell.font = Font(name="Arial", bold=True, color="FFFFFF")
            cell.alignment = Alignment(horizontal="center")
        for row_idx, category in enumerate(sorted(counts), start=start + 1):
            ws.cell(row_idx, 1, category)
            ws.cell(row_idx, 2, counts[category])
            ws.cell(row_idx, 3, high_counts[category])
            ws.cell(row_idx, 4, amounts[category])
        if counts:
            chart = BarChart()
            chart.title = "Complaint Count per Fraud Type"
            data = Reference(ws, min_col=2, min_row=start, max_row=start + len(counts))
            cats = Reference(ws, min_col=1, min_row=start + 1, max_row=start + len(counts))
            chart.add_data(data, titles_from_data=True)
            chart.set_categories(cats)
            ws.add_chart(chart, "F9")
        self._fit_columns(ws)

    def _data_sheet(self, ws: Any, complaints: list[dict[str, Any]]) -> None:
        """Create one formatted complaint data sheet."""
        ws.append(REPORT_COLUMNS)
        for cell in ws[1]:
            cell.fill = PatternFill("solid", fgColor=NAVY)
            cell.font = Font(name="Arial", bold=True, color="FFFFFF")
            cell.alignment = Alignment(horizontal="center", vertical="center")
        ws.row_dimensions[1].height = 30
        for complaint in complaints:
            values = [
                complaint.get("date_received", ""),
                complaint.get("complainant_email", ""),
                complaint.get("complainant_name", ""),
                complaint.get("subject", ""),
                complaint.get("fraud_type", ""),
                complaint.get("date_of_fraud", ""),
                complaint.get("bank_account_no", ""),
                complaint.get("upi_id", ""),
                complaint.get("fraudster_phone", ""),
                complaint.get("amount_lost", ""),
                complaint.get("bank_name", ""),
                complaint.get("transaction_id", ""),
                complaint.get("account_frozen", ""),
                complaint.get("frozen_by", ""),
                complaint.get("date_of_freeze", ""),
                complaint.get("freeze_ref_no", ""),
                complaint.get("sim_blocked", ""),
                complaint.get("telecom_operator", ""),
                complaint.get("sim_number_blocked", ""),
                complaint.get("amount_frozen", ""),
                complaint.get("complainants_plea", ""),
                complaint.get("key_evidence", ""),
                complaint.get("severity", ""),
            ]
            ws.append([prevent_formula_injection(value) for value in values])
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
        for row_idx in range(2, ws.max_row + 1):
            severity = str(ws.cell(row_idx, 23).value or "")
            color = {"High": HIGH_COLOR, "Medium": MEDIUM_COLOR, "Low": LOW_COLOR}.get(severity)
            fill = PatternFill("solid", fgColor=color or ("F7F9FC" if row_idx % 2 == 0 else "FFFFFF"))
            for cell in ws[row_idx]:
                cell.fill = fill
                cell.alignment = Alignment(vertical="top", wrap_text=True)
        for row in ws.iter_rows():
            for cell in row:
                cell.font = Font(name="Arial", bold=cell.row == 1, color="FFFFFF" if cell.row == 1 else "000000")
        self._fit_columns(ws)

    def _fit_columns(self, ws: Any) -> None:
        """Auto-fit columns with a minimum width."""
        for column_cells in ws.columns:
            length = max(len(str(cell.value or "")) for cell in column_cells)
            ws.column_dimensions[get_column_letter(column_cells[0].column)].width = min(max(length + 2, 15), 55)

    def _filter_for_sheet(self, complaints: list[dict[str, Any]], sheet_name: str) -> list[dict[str, Any]]:
        """Return complaints belonging on one sheet."""
        if sheet_name == "All Complaints":
            return complaints
        return [complaint for complaint in complaints if sheet_name in _types(complaint)]

    def _encrypt_xlsx(self, source: Path, target: Path, password: str) -> None:
        """Encrypt an xlsx inside an AES-256 ZIP container."""
        if pyzipper is None:
            raise RuntimeError("pyzipper is required for encrypted report export")
        with pyzipper.AESZipFile(target, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zip_file:
            zip_file.setpassword(password.encode("utf-8"))
            zip_file.setencryption(pyzipper.WZ_AES, nbits=256)
            zip_file.write(source, arcname=source.name)


def _types(complaint: dict[str, Any]) -> list[str]:
    """Split the stored fraud type list."""
    raw = str(complaint.get("fraud_type") or "Other/Unclassified")
    return [item.strip() for item in raw.split(";") if item.strip()]
