import {
  defineRailway,
  github,
  project,
  service,
} from "railway/iac";

export default defineRailway(() => {
  const sentinel = service("sentinel-proxy", {
    source: github("bradglenn6/sentinel-proxy", { branch: "main" }),
    build: {
      builder: "DOCKERFILE",
      dockerfilePath: "Dockerfile",
    },
    replicas: 1,
    healthcheck: "/healthz",
    healthcheckTimeout: 60,
  });

  return project("sentinel-proxy", {
    resources: [sentinel],
  });
});