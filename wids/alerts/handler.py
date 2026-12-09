from typing import Dict, List, Optional
import json
import os

from rich.console import Console
from rich.markup import escape

from wids.core.models import Alert, Severity
from wids.alerts.formatters import AlertFormatter


class AlertHandler:
    def __init__(
        self,
        output_file: Optional[str] = "alerts.json",
        console: Optional[Console] = None,
        max_alerts: int = 10000,
    ):
        self.output_file = output_file
        self.console = console or Console()
        self.max_alerts = max(1, max_alerts)
        self.alerts: List[Alert] = []
        self._severity_counts: Dict[str, int] = {s.value: 0 for s in Severity}
        self._total_alerts: int = 0

    def handle(self, alert: Alert) -> None:
        """Handle a single security alert."""
        if len(self.alerts) >= self.max_alerts:
            self.alerts.pop(0)
        self.alerts.append(alert)
        self._severity_counts[alert.severity.value] = self._severity_counts.get(alert.severity.value, 0) + 1
        self._total_alerts += 1

        # Print formatted panel to terminal
        panel = AlertFormatter.to_panel(alert)
        self.console.print(panel)

        # Append to JSON alert file if configured
        if self.output_file:
            self._write_json_alert(alert)

    def _write_json_alert(self, alert: Alert) -> None:
        """Append an alert record to the JSON file."""
        try:
            dir_name = os.path.dirname(self.output_file)
            if dir_name:
                os.makedirs(os.path.abspath(dir_name), exist_ok=True)
            with open(self.output_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(alert.to_dict()) + "\n")
        except Exception as e:
            self.console.print(f"[red]Failed to write alert to file {escape(str(self.output_file))}: {escape(str(e))}[/red]")

    def get_summary(self) -> dict:
        """Return counts of alerts grouped by severity."""
        summary = dict(self._severity_counts)
        summary["TOTAL"] = self._total_alerts
        return summary
