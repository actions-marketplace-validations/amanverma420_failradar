"""Universal CI/CD provider adapter layer."""

from failradar.adapters.base import CIProvider, NormalizedBuildEvent
from failradar.adapters.github_actions import GitHubActionsAdapter
from failradar.adapters.gitlab_ci import GitLabCIAdapter
from failradar.adapters.jenkins import JenkinsAdapter
from failradar.adapters.notifications import dispatch_alert_notification

__all__ = [
    "CIProvider",
    "GitHubActionsAdapter",
    "GitLabCIAdapter",
    "JenkinsAdapter",
    "NormalizedBuildEvent",
    "dispatch_alert_notification",
]
