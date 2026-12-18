// k6 HTTP load test for FailRadar public & authenticated analysis endpoints
// Usage: k6 run -e BASE_URL=http://127.0.0.1:8000 benchmarks/k6_load.js
import http from "k6/http";
import { check, sleep } from "k6";

export const options = {
  stages: [
    { duration: "15s", target: 10 },
    { duration: "30s", target: 25 },
    { duration: "15s", target: 0 },
  ],
  thresholds: {
    http_req_duration: ["p(95)<250"],
    http_req_failed: ["rate<0.01"],
  },
};

const BASE_URL = __ENV.BASE_URL || "http://127.0.0.1:8000";

export default function () {
  const payload = JSON.stringify({
    raw_log:
      "ERROR: failed to pull image: 429 Too Many Requests\ntoomanyrequests: You have reached your pull rate limit.\nProcess completed with exit code 1",
    job_name: "k6-docker-build",
    provider: "github_actions",
  });
  const res = http.post(`${BASE_URL}/api/v1/public/analyze`, payload, {
    headers: { "Content-Type": "application/json" },
  });
  check(res, {
    "status is 200": (r) => r.status === 200,
    "classified infrastructure": (r) => r.json("analysis.category") === "infrastructure",
  });
  sleep(0.2);
}
