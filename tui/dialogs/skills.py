"""Skill selection and management screens."""

from __future__ import annotations

import asyncio
from typing import Callable

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.events import Key
from textual.screen import ModalScreen
from textual.widgets import OptionList, Static

from mitsu.config import MARKETPLACES, SKILLS, SkillStore


class SkillPanel(Vertical):
    BINDINGS = [
        Binding("tab", "toggle_skill", "Toggle skill", priority=True),
        Binding("space", "toggle_skill", "Toggle skill", priority=True),
        Binding("escape", "cancel", "Back", priority=True),
    ]

    def __init__(
        self,
        store: SkillStore,
        onboarding: bool = False,
        on_finish: Callable[[bool], None] | None = None,
        id: str | None = None,
    ) -> None:
        super().__init__(id=id, classes="skill-panel")
        self.store = store
        self.onboarding = onboarding
        self.on_finish = on_finish
        self.selected: set[str] = set()
        self.message = ""
        self.stage = "list"

    def compose(self) -> ComposeResult:
        yield Static("SKILLS", id="skill-title", markup=False)
        yield Static("", id="skill-detail", markup=False)
        yield OptionList(id="skill-list", compact=True)
        yield Static("", id="skill-status", markup=False)
        yield Static("↑ / ↓ choose    Tab toggle    Enter apply    Esc back", id="skill-hint", markup=False)

    def on_mount(self) -> None:
        self._render_list()

    def action_toggle_skill(self) -> None:
        options = self.query_one("#skill-list", OptionList)
        index = options.highlighted
        entries = self._entries()
        if self.stage != "list" or index is None or not 0 <= index < len(entries):
            return
        skill_id = entries[index][0]
        if skill_id in self.selected:
            self.selected.remove(skill_id)
        else:
            self.selected.add(skill_id)
        self._render_list(focus=True, selected=index)

    def action_cancel(self) -> None:
        if self.stage == "marketplaces":
            self._render_list(focus=True)
            return
        self._finish(False)

    def on_key(self, event: Key) -> None:
        if event.key == "tab" and self.stage_is_list:
            event.stop()
            self.action_toggle_skill()

    @property
    def stage_is_list(self) -> bool:
        return self.stage == "list"

    def _entries(self) -> list[tuple[str, str, str]]:
        entries = [(skill.id, skill.name, skill.description) for skill in SKILLS]
        if not self.onboarding:
            for skill_id in self.store.imported_skill_ids():
                state = self.store.state_for(skill_id)
                entries.append(
                    (
                        skill_id,
                        str(state.get("name") or skill_id),
                        str(state.get("description") or "Imported Claude-style skill."),
                    )
                )
        return entries

    async def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_list.id != "skill-list" or event.option_index is None:
            return
        if self.stage == "marketplaces":
            if event.option_index == len(MARKETPLACES):
                self._render_list(focus=True)
                return
            marketplace = MARKETPLACES[event.option_index]
            self.query_one("#skill-status", Static).update(
                f"Downloading {marketplace.name} and checking its Skill folders…"
            )
            try:
                imported = await asyncio.to_thread(self.store.install_marketplace, marketplace.id)
            except ValueError as error:
                self.message = f"Could not install {marketplace.name}: {error}"
            else:
                self.message = f"Imported {len(imported)} Skill(s) from {marketplace.name}."
            self._render_list(focus=True)
            return
        if self.onboarding:
            await self._apply_selected()
            return
        entries = self._entries()
        if event.option_index == len(entries):
            self._show_marketplaces()
            return
        if not 0 <= event.option_index < len(entries):
            return
        skill_id, name, _description = entries[event.option_index]
        enabled = self.store.toggle(skill_id)
        self.message = f"{name} {'enabled' if enabled else 'disabled'}."
        self._render_list(focus=True, selected=event.option_index)

    async def _apply_selected(self) -> None:
        for skill in SKILLS:
            self.store.set_enabled(skill.id, skill.id in self.selected)
        self.message = (
            f"Enabled {len(self.selected)} skill(s)."
            if self.selected
            else "No skills enabled."
        )
        self._finish(True)

    def _finish(self, saved: bool) -> None:
        if self.on_finish:
            self.on_finish(saved)

    def _render_list(self, *, focus: bool = False, selected: int = 0) -> None:
        self.stage = "list"
        options = self.query_one("#skill-list", OptionList)
        options.clear_options()
        if self.onboarding:
            title = "CHOOSE SKILLS"
            detail = "Select optional capabilities for Mitsu. Setup and permission checks run when a skill is enabled."
            self.selected = set(self.selected)
        else:
            title = "MANAGE SKILLS"
            detail = "Enter toggles installed skills. Install New Skill opens the configured marketplaces."
        entries = self._entries()
        options.add_options([
            f"{'[x]' if (skill_id in self.selected if self.onboarding else self.store.is_enabled(skill_id)) else '[ ]'} "
            f"{name}  ·  {description}"
            for skill_id, name, description in entries
        ])
        if not self.onboarding:
            options.add_option("[+] INSTALL NEW SKILL  ·  browse marketplaces")
        option_count = len(entries) + (0 if self.onboarding else 1)
        options.highlighted = min(selected, max(0, option_count - 1))
        self.query_one("#skill-title", Static).update(title)
        self.query_one("#skill-detail", Static).update(detail)
        self.query_one("#skill-status", Static).update(self.message)
        self.query_one("#skill-hint", Static).update(
            "↑ / ↓ choose    Tab toggle    Enter enable selected    Esc skip"
            if self.onboarding
            else "↑ / ↓ choose    Enter enable / disable    Esc back"
        )
        if focus:
            options.focus()

    def _show_marketplaces(self) -> None:
        self.stage = "marketplaces"
        options = self.query_one("#skill-list", OptionList)
        options.clear_options()
        options.add_options([
            f"{marketplace.name}  ·  {marketplace.description}"
            for marketplace in MARKETPLACES
        ])
        options.add_option("← Back to installed skills")
        options.highlighted = 0
        self.query_one("#skill-title", Static).update("INSTALL SKILL")
        self.query_one("#skill-detail", Static).update(
            "Choose a marketplace. Mitsu downloads the repository, imports SKILL.md folders, and leaves them disabled until you enable them."
        )
        self.query_one("#skill-status", Static).update(self.message)
        self.query_one("#skill-hint", Static).update("↑ / ↓ choose    Enter install    Esc back")
        options.focus()


class SkillsDialog(ModalScreen[bool | None]):
    BINDINGS = [Binding("escape", "cancel", "Close", priority=True)]

    def __init__(self, store: SkillStore) -> None:
        super().__init__()
        self.store = store

    def compose(self) -> ComposeResult:
        yield SkillPanel(self.store, onboarding=False, on_finish=self._panel_finished, id="skills-dialog-panel")

    def _panel_finished(self, saved: bool) -> None:
        self.dismiss(saved)

    def action_cancel(self) -> None:
        self.dismiss(None)
