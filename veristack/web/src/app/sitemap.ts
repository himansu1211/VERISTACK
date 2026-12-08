import type { MetadataRoute } from 'next';

export default function sitemap(): MetadataRoute.Sitemap {
  const siteUrl = process.env.NEXT_PUBLIC_SITE_URL || 'http://localhost:3002';
  return [
    { url: `${siteUrl}/`, changeFrequency: 'weekly', priority: 1 },
    { url: `${siteUrl}/scanner`, changeFrequency: 'weekly', priority: 0.9 },
    { url: `${siteUrl}/methodology`, changeFrequency: 'monthly', priority: 0.7 },
  ];
}
