import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  images: {
    formats: ['image/webp'],
  },
  async redirects() {
    return [
      {
        source: '/detect',
        destination: '/scanner',
        statusCode: 301,
      },
      {
        source: '/home',
        destination: '/',
        statusCode: 301,
      },
    ];
  },
};

export default nextConfig;
