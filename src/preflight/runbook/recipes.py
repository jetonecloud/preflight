"""Which recipe goes with which finding."""

from __future__ import annotations

from preflight.core.findings import Finding
from preflight.runbook import access, cost, services
from preflight.runbook.commands import UnsafeValue
from preflight.runbook.steps import Recipe, Recipes

RECIPES: Recipes = {**cost.RECIPES, **access.RECIPES, **services.RECIPES}


def recipe_for(finding: Finding) -> Recipe | None:
    """What to run about a finding, or `None` if there's nothing to run.

    A resource with a name no command can hold safely has nothing to run
    either: the finding still says what to do, and somebody can do it in the
    console.
    """
    write = RECIPES.get(finding.check)
    recipe = write(finding) if write else None
    if recipe is None:
        return None
    try:
        for step in recipe.steps:
            str(step.command)
    except UnsafeValue:
        return None
    return recipe
