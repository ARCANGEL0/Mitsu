"""General settings hub for session-level configuration."""

from __future__ import annotations

from typing import Callable

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, OptionList, Static

from mitsu.config import PreferencesStore, SwarmSettings

_SETTINGS = (
    ("Provider and model", "provider", "Choose the active model provider and update its connection."),
    ("Search providers", "search", "Configure, validate, enable, or pause web search engines."),
    ("Manage skills", "skills", "Enable or disable installed skills and review the available skill catalog."),
    ("MCP servers", "mcp", "Configure custom servers and installed RedTeam Armory tools."),
    ("Permissions and approvals", "planned", "Planned: approval defaults, saved command approvals, and MCP tool approvals."),
    ("Tool access", "planned", "Planned: choose which shell, file, search, and MCP tools are available."),
    ("Authorized scope", "planned", "Planned: scope reminders, target allowlists, and out-of-scope safeguards."),
    ("Autonomy and reasoning", "planned", "Planned: default workflow mode, aggressiveness level, and reasoning effort."),
    ("Privacy and session data", "planned", "Planned: history retention, export defaults, and local data controls."),
    ("Appearance and companion", "planned", "Planned: theme, motion, companion, and animation preferences."),
    ("Network and proxy", "planned", "Planned: proxy routing, request timeouts, and per-provider network settings."),
    ("Input and notifications", "planned", "Planned: keyboard shortcuts, queue behavior, and notification preferences."),
    ("Usage configuration", "usage", "Set worker, request, action, runtime, and provider/model settings for delegated work."),
)


class ConfigurationDialog(ModalScreen[str | None]):
    """One entry point for current settings and future configuration areas."""

    BINDINGS = [Binding("escape", "cancel", "Close", priority=True)]

    def compose(self) -> ComposeResult:
        with Vertical(id="general-config-dialog"):
            yield Static("MITSU SETTINGS", id="general-config-title", markup=False)
            yield Static(
                "Choose a settings area. Items marked Planned are design placeholders for upcoming controls.",
                id="general-config-description",
                markup=False,
            )
            yield OptionList(
                *(f"{label}  ·  {'open' if action != 'planned' else 'planned'}" for label, action, _ in _SETTINGS),
                id="general-config-options",
                compact=True,
                markup=False,
            )
            yield Static("", id="general-config-detail", markup=False)
            yield Static("↑ / ↓ choose    Enter open    Esc close", id="general-config-hint", markup=False)

    def on_mount(self) -> None:
        self.query_one("#general-config-options", OptionList).focus()

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_list.id != "general-config-options" or event.option_index is None:
            return
        _, action, detail = _SETTINGS[event.option_index]
        if action in {"provider", "search", "mcp", "skills", "usage"}:
            self.dismiss(action)
            return
        self.query_one("#general-config-detail", Static).update(detail)

    def action_cancel(self) -> None:
        self.dismiss(None)


class UsageConfigurationPanel(Vertical):
    BINDINGS = [Binding("escape", "cancel", "Close", priority=True)]

    def __init__(self, preferences: PreferencesStore, on_finish: Callable[[bool | None], None] | None = None, **kwargs) -> None:
        super().__init__(**kwargs)
        self.preferences = preferences
        self.settings = preferences.swarm_settings()
        self.on_finish = on_finish

    def compose(self) -> ComposeResult:
        with Vertical(id="general-config-dialog"):
            yield Static("USAGE CONFIGURATION", id="general-config-title", markup=False)
            yield Static("These settings apply to delegated workers and their supervisor.", id="general-config-description", markup=False)
            with VerticalScroll(id="usage-fields"):
                yield Static("Active workers", classes="session-label", markup=False)
                yield Input(value=self._value(self.settings.active_workers), placeholder="blank = no limit", id="usage-active-workers")
                yield Static("Queued tasks", classes="session-label", markup=False)
                yield Input(value=self._value(self.settings.queued_tasks), placeholder="blank = no limit", id="usage-queued-tasks")
                yield Static("Total token limit", classes="session-label", markup=False)
                yield Input(value=self._value(self.settings.token_limit), placeholder="blank = no limit", id="usage-token-limit")
                yield Static("Worker token limit", classes="session-label", markup=False)
                yield Input(value=self._value(self.settings.worker_token_limit), placeholder="blank = no limit", id="usage-worker-token-limit")
                yield Static("Supervisor token limit", classes="session-label", markup=False)
                yield Input(value=self._value(self.settings.supervisor_token_limit), placeholder="blank = no limit", id="usage-supervisor-token-limit")
                yield Static("Synthesis token limit", classes="session-label", markup=False)
                yield Input(value=self._value(self.settings.synthesis_token_limit), placeholder="blank = no limit", id="usage-synthesis-token-limit")
                yield Static("Request limit", classes="session-label", markup=False)
                yield Input(value=self._value(self.settings.request_limit), placeholder="blank = no limit", id="usage-request-limit")
                yield Static("Action limit", classes="session-label", markup=False)
                yield Input(value=self._value(self.settings.action_limit), placeholder="blank = no limit", id="usage-action-limit")
                yield Static("Worker action limit", classes="session-label", markup=False)
                yield Input(value=self._value(self.settings.worker_action_limit), placeholder="blank = no limit", id="usage-worker-action-limit")
                yield Static("Runtime limit (seconds)", classes="session-label", markup=False)
                yield Input(value=self._value(self.settings.runtime_limit_seconds), placeholder="blank = no limit", id="usage-runtime-limit")
                yield Static("Worker provider", classes="session-label", markup=False)
                yield Input(value=self.settings.worker_provider, placeholder="operator", id="usage-worker-provider")
                yield Static("Worker model", classes="session-label", markup=False)
                yield Input(value=self.settings.worker_model, placeholder="operator", id="usage-worker-model")
            yield Button("Save", id="usage-save")
            yield Static("Workers use the configured provider and model. Mitsu cannot change them.", id="general-config-detail", markup=False)

    @staticmethod
    def _value(value: int | None) -> str:
        return "" if value is None else str(value)

    def on_mount(self) -> None:
        self.query_one("#usage-active-workers", Input).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "usage-save":
            return
        try:
            def number(field_id: str) -> int | None:
                value = self.query_one(field_id, Input).value.strip()
                return None if not value else max(1, int(value))

            self.settings.active_workers = number("#usage-active-workers")
            self.settings.queued_tasks = number("#usage-queued-tasks")
            self.settings.token_limit = number("#usage-token-limit")
            self.settings.worker_token_limit = number("#usage-worker-token-limit")
            self.settings.supervisor_token_limit = number("#usage-supervisor-token-limit")
            self.settings.synthesis_token_limit = number("#usage-synthesis-token-limit")
            self.settings.request_limit = number("#usage-request-limit")
            self.settings.action_limit = number("#usage-action-limit")
            self.settings.worker_action_limit = number("#usage-worker-action-limit")
            self.settings.runtime_limit_seconds = number("#usage-runtime-limit")
            self.settings.worker_provider = self.query_one("#usage-worker-provider", Input).value.strip() or "operator"
            self.settings.worker_model = self.query_one("#usage-worker-model", Input).value.strip() or "operator"
        except ValueError:
            self.query_one("#general-config-detail", Static).update("Limits must be positive whole numbers or blank.")
            return
        self.preferences.save_swarm_settings(self.settings)
        if self.on_finish:
            self.on_finish(True)

    def action_cancel(self) -> None:
        if self.on_finish:
            self.on_finish(None)


class UsageConfigurationDialog(ModalScreen[bool | None]):
    BINDINGS = [Binding("escape", "cancel", "Close", priority=True)]

    def __init__(self, preferences: PreferencesStore) -> None:
        super().__init__()
        self.preferences = preferences

    def compose(self) -> ComposeResult:
        yield UsageConfigurationPanel(self.preferences, on_finish=self.dismiss, id="usage-configuration-panel")

    def action_cancel(self) -> None:
        self.dismiss(None)
