/** @type {import('next').NextConfig} */
const gatewayInternalUrl = process.env.GATEWAY_INTERNAL_URL ?? 'http://127.0.0.1:3000';

const nextConfig = {
  output: 'standalone',
  reactStrictMode: true,
  poweredByHeader: false,
  async rewrites() {
    return [
      {
        source: '/api/:path*',
        destination: `${gatewayInternalUrl.replace(/\/+$/, '')}/api/:path*`,
      },
    ];
  },
};

export default nextConfig;
