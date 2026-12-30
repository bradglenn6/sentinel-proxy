import { defineRailway, project, service } from "railway/iac";
// This repository manages only its own resources in the environment. Other
// repositories export their own partial name.
// See https://docs.railway.com/infrastructure-as-code#multi-repo-projects
export const partial = "sentinel-proxy";
export default defineRailway(() => {
  const sentinelProxy = service("sentinel-proxy", {
    build: { buildEnvironment: "V3", builder: "DOCKERFILE", dockerfilePath: "Dockerfile" },
    healthcheck: "/health",
    healthcheckTimeout: 60,
    replicas: { "iad": 1 },
  });

  return project("sentinel-proxy", {
    variables: { managed: false },
    resources: [sentinelProxy],
  });
});
