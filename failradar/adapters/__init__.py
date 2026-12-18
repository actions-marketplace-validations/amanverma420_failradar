"""Universal CI/CD provider adapter layer."""

from failradar.adapters.azure_devops import AzureDevOpsAdapter
from failradar.adapters.base import CIProvider, NormalizedBuildEvent
from failradar.adapters.circleci import CircleCIAdapter
from failradar.adapters.github_actions import GitHubActionsAdapter
from failradar.adapters.gitlab_ci import GitLabCIAdapter
from failradar.adapters.jenkins import JenkinsAdapter
from failradar.adapters.notifications import dispatch_alert_notification

__all__ = [
    "AzureDevOpsAdapter",
    "CIProvider",
    "CircleCIAdapter",
    "GitHubActionsAdapter",
    "GitLabCIAdapter",
    "JenkinsAdapter",
    "NormalizedBuildEvent",
    "dispatch_alert_notification",
]
