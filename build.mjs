// Build: turn posts/*.md into public/posts.js, and assemble the deploy folder.
//
//   node build.mjs
//
// You write markdown in posts/. This produces the posts.js your site loads,
// then copies the static files into public/ for deployment. Never edit
// posts.js by hand — it is generated.

import fs from 'node:fs';
import path from 'node:path';
import { marked } from 'marked';

const ROOT = process.cwd();
const POSTS_DIR = path.join(ROOT, 'posts');
const OUT_DIR = path.join(ROOT, 'public');

const MONTHS = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];

// ── minimal front-matter parser (--- ... --- at top of file) ──────────────
function parseFrontMatter(raw) {
  if (!raw.startsWith('---')) return { data: {}, body: raw };
  const end = raw.indexOf('\n---', 3);
  if (end === -1) return { data: {}, body: raw };
  const fmBlock = raw.slice(3, end).trim();
  const body = raw.slice(end + 4).replace(/^\s*\n/, '');
  const data = {};
  for (const line of fmBlock.split('\n')) {
    const i = line.indexOf(':');
    if (i === -1) continue;
    const key = line.slice(0, i).trim();
    let val = line.slice(i + 1).trim();
    if (val.startsWith('[') && val.endsWith(']')) {
      val = val.slice(1, -1).split(',').map((s) => s.trim().replace(/^["']|["']$/g, '')).filter(Boolean);
    } else {
      val = val.replace(/^["']|["']$/g, '');
    }
    data[key] = val;
  }
  return { data, body };
}

function formatDate(iso) {
  // "2026-07-06" -> "06 Jul 2026"
  const [y, m, d] = String(iso).split('-');
  return `${d} ${MONTHS[parseInt(m, 10) - 1]} ${y}`;
}

function readingStats(body) {
  // Count prose words, ignoring fenced code blocks and markdown punctuation.
  const prose = body.replace(/```[\s\S]*?```/g, ' ').replace(/[#>*_`\-\[\]()]/g, ' ');
  const words = prose.split(/\s+/).filter(Boolean).length;
  const mins = Math.max(1, Math.round(words / 200));
  return { words: `${words} words`, mins: `${mins} min read` };
}

const SITE = 'https://christianrageth.ch';

const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

// First prose paragraph as plain text, unless the front matter sets `description:`.
function describe(data, html) {
  if (data.description) return data.description;
  const p = (html.match(/<p>([\s\S]*?)<\/p>/) || [])[1] || data.title;
  const text = p.replace(/<[^>]+>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
  return text.length <= 155 ? text : text.slice(0, 155).replace(/\s+\S*$/, '') + '…';
}

function postPage(p) {
  const url = `${SITE}/posts/${p.slug}/`;
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>${esc(p.title)} · Christian Rageth</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<meta name="description" content="${esc(p.description)}">
<link rel="canonical" href="${url}">
<meta property="og:type" content="article">
<meta property="og:title" content="${esc(p.title)}">
<meta property="og:description" content="${esc(p.description)}">
<meta property="og:url" content="${url}">
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;700&display=swap" rel="stylesheet">
<link rel="stylesheet" href="/style.css">
<script>if (localStorage.getItem('theme') === 'light') document.documentElement.classList.add('light');</script>
</head>
<body>
<div class="site-wrap">
  <nav id="nav">
    <a class="nav-logo" href="/">&gt;_ christianrageth</a>
    <a class="navlink" href="/">about</a>
    <a class="navlink" href="/#cv">cv</a>
    <a class="navlink active" href="/#writing">writing</a>
    <button class="theme-toggle" title="Toggle light/dark mode" onclick="localStorage.setItem('theme', document.documentElement.classList.toggle('light') ? 'light' : 'dark'); this.textContent = localStorage.getItem('theme') === 'light' ? '☾' : '☀'">☀</button>
    <script>if (document.documentElement.classList.contains('light')) document.currentScript.previousElementSibling.textContent = '☾';</script>
  </nav>
  <div class="content">
    <article class="post-content">
      <div class="meta"><span>${p.date}</span><span>·</span><span>${p.words}</span><span>·</span><span>${p.mins}</span></div>
      <h1 class="post-title">${esc(p.title)}</h1>
      ${p.content}
      <div class="post-tags-row">${p.tags.map((t) => `<span class="tag">${esc(t)}</span>`).join('')}</div>
    </article>
  </div>
</div>
<footer>
  <span>© 2026 Christian Rageth · posts <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener license" style="color:inherit">CC BY 4.0</a></span>
  <span>&gt;_ christianrageth</span>
</footer>
</body>
</html>
`;
}

// ── read + render posts ───────────────────────────────────────────────────
if (!fs.existsSync(POSTS_DIR)) { console.error('No posts/ directory found.'); process.exit(1); }

const files = fs.readdirSync(POSTS_DIR).filter((f) => f.endsWith('.md'));
const posts = files.map((file) => {
  const raw = fs.readFileSync(path.join(POSTS_DIR, file), 'utf8');
  const { data, body } = parseFrontMatter(raw);
  if (!data.title || !data.date) {
    console.error(`! ${file}: missing title or date in front matter — skipped`);
    return null;
  }
  const { words, mins } = readingStats(body);
  const content = marked.parse(body).trim();
  return {
    slug: file.replace(/^\d{4}-\d{2}-\d{2}-/, '').replace(/\.md$/, ''),
    description: describe(data, content),
    title: data.title,
    date: formatDate(data.date),
    _sort: data.date,
    type: data.type || 'post',
    tags: Array.isArray(data.tags) ? data.tags : (data.tags ? [data.tags] : []),
    words,
    mins,
    content,
  };
}).filter(Boolean);

// newest first
posts.sort((a, b) => (a._sort < b._sort ? 1 : a._sort > b._sort ? -1 : 0));
posts.forEach((p) => delete p._sort);

// ── write public/ ─────────────────────────────────────────────────────────
fs.rmSync(OUT_DIR, { recursive: true, force: true });
fs.mkdirSync(OUT_DIR, { recursive: true });

const banner = '/* AUTO-GENERATED by build.mjs from posts/*.md — do not edit by hand. */\n';
fs.writeFileSync(path.join(OUT_DIR, 'posts.js'), banner + 'const POSTS = ' + JSON.stringify(posts.map(({ content, description, ...p }) => p), null, 2) + ';\n');

// One page per post, plus a sitemap that lists them.
const slugs = new Set();
for (const p of posts) {
  if (slugs.has(p.slug)) { console.error(`! two posts share the slug "${p.slug}"`); process.exit(1); }
  slugs.add(p.slug);
  const dir = path.join(OUT_DIR, 'posts', p.slug);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'index.html'), postPage(p));
}
const urls = ['/', '/lens/', '/lens/ioc/', '/lens/log/', '/lens/time/', '/lens/syntax/', ...posts.map((p) => `/posts/${p.slug}/`)];
fs.writeFileSync(path.join(OUT_DIR, 'sitemap.xml'),
  '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
  urls.map((u) => `  <url><loc>${SITE}${u}</loc></url>\n`).join('') + '</urlset>\n');

// Copy static files into public/. Add more names/dirs here if your site grows.
const STATIC_FILES = ['index.html', 'pfp.png', 'favicon.ico', 'favicon.svg', 'style.css', 'robots.txt', 'CNAME', '.nojekyll'];
for (const f of STATIC_FILES) {
  const src = path.join(ROOT, f);
  if (fs.existsSync(src)) fs.copyFileSync(src, path.join(OUT_DIR, f));
}
// Copy an optional static/ directory wholesale (Hugo-style).
const staticDir = path.join(ROOT, 'static');
if (fs.existsSync(staticDir)) fs.cpSync(staticDir, OUT_DIR, { recursive: true });

console.log(`Built ${posts.length} posts -> public/posts.js`);
posts.forEach((p) => console.log(`  · ${p.date}  ${p.title}  (${p.words}, ${p.mins})`));
