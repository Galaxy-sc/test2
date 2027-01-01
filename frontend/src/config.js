export const APP_CONFIG = {
  github: {
    owner: "galaxy-sc",
    repo: "test2",
    branch: "data",
    workflowId: "generate-cert.yml"
  },
  worker: {
    baseUrl: "https://owasp-crt-proxy.betaa-facebook.workers.dev"
  },
  domain: "https://galaxy-sc.github.io/test2",
  assetsPath: "/test2/assets",
};

export const SCORE_THRESHOLDS = { silver: 0.000818, gold: 0.006063 };
