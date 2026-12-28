import type { NextConfig } from "next";

const config: NextConfig = {
  // A Vercel monta a saída do jeito dela; `standalone` é para o container.
  output: process.env.VERCEL ? undefined : "standalone",
  poweredByHeader: false,
  reactStrictMode: true,
  experimental: {
    // A explicação gerada na hora pode levar mais que os 30 s padrão do repasse para a API.
    proxyTimeout: 120_000,
  },
  async headers() {
    // A política de conteúdo, que muda a cada pedido, fica em proxy.ts.
    return [
      {
        source: "/:path*",
        headers: [
          { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
        ],
      },
    ];
  },
};

export default config;
