/**
 * Zero-dependency TypeScript SDK for FailRadar CI/CD Failure Intelligence API.
 */

export interface FailRadarClientOptions {
  baseUrl: string;
  apiKey?: string;
  bearerToken?: string;
}

export interface IngestFailureInput {
  repo_name: string;
  raw_log: string;
  job_name?: string;
  provider?:
    | "github_actions"
    | "gitlab_ci"
    | "jenkins"
    | "circleci"
    | "azure_devops"
    | "bitbucket"
    | "buildkite"
    | "aws_codebuild"
    | "generic";
  branch?: string;
  commit_sha?: string;
  pr_number?: number;
  run_id?: string;
  run_url?: string;
  persist?: boolean;
}

export interface AnalysisResult {
  fingerprint: string;
  category: string;
  subcategory: string;
  root_cause: string;
  summary: string;
  confidence: number;
  retry_safe: boolean;
  retry_reason: string;
  owner_team: string;
  failing_tests: string[];
  suggested_actions: string[];
  secondary_findings: Array<Record<string, unknown>>;
  timeline: Array<{ line_number: number; timestamp: string; kind: string; message: string; is_primary: boolean }>;
}

export class FailRadarClient {
  private readonly baseUrl: string;
  private readonly apiKey?: string;
  private readonly bearerToken?: string;

  constructor(options: FailRadarClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.apiKey = options.apiKey;
    this.bearerToken = options.bearerToken;
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/json",
    };
    if (this.apiKey) headers["X-API-Key"] = this.apiKey;
    else if (this.bearerToken) headers["Authorization"] = `Bearer ${this.bearerToken}`;

    const resp = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (!resp.ok) {
      const errText = await resp.text();
      throw new Error(`FailRadar API error (${resp.status}): ${errText}`);
    }
    return (await resp.json()) as T;
  }

  analyzePublic(raw_log: string, job_name = "ci-build", provider = "github_actions") {
    return this.request<{ analysis: AnalysisResult; pr_markdown: string }>("POST", "/api/v1/public/analyze", {
      raw_log,
      job_name,
      provider,
    });
  }

  ingestFailure(input: IngestFailureInput) {
    return this.request<{ persisted: boolean; failure: Record<string, unknown>; analysis: AnalysisResult; pr_markdown: string }>(
      "POST",
      "/api/v1/failures/ingest",
      { persist: true, ...input }
    );
  }

  batchIngest(items: IngestFailureInput[]) {
    return this.request<{ ingested: number; results: Array<Record<string, unknown>> }>("POST", "/api/v1/failures/batch", {
      items,
    });
  }

  ingestJunit(repo_name: string, xml_content: string, branch = "main", commit_sha = "") {
    return this.request<Record<string, unknown>>("POST", "/api/v1/reports/junit", {
      repo_name,
      xml_content,
      branch,
      commit_sha,
    });
  }

  compareFailures(leftId: string, rightId: string) {
    const qs = new URLSearchParams({ left_id: leftId, right_id: rightId }).toString();
    return this.request<Record<string, unknown>>("GET", `/api/v1/failures/compare?${qs}`);
  }

  getPredictions(days = 30) {
    return this.request<Record<string, unknown>>("GET", `/api/v1/analytics/predictions?days=${days}`);
  }

  submitFeedback(failureId: string, verdict: "correct" | "incorrect", corrected_category = "", note = "") {
    return this.request<Record<string, unknown>>("POST", `/api/v1/failures/${failureId}/feedback`, {
      verdict,
      corrected_category,
      note,
    });
  }
}
