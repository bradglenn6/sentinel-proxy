import {
  defineRailway,
  github,
  project,
  service,
} from "railway/iac";

export const partial = "sentinel-proxy";

export default defineRailway(() => {
  const sentinel = service("sentinel-proxy", {
    source: github("bradglenn6/sentinel-proxy", { branch: "main" }),
    build: {
      buildEnvironment: "V3",
      builder: "DOCKERFILE",
      dockerfilePath: "Dockerfile",
    },
    replicas: 1,
    healthcheck: "/healthz",
    healthcheckTimeout: 60,
  });

  return project("sentinel-proxy", {
    variables: { managed: false },
    resources: [sentinel],
  });
});
