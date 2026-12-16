-- Starter analysis queries. Open data/radar.db in DB Browser for SQLite,
-- go to "Execute SQL", paste one query at a time, and press Ctrl+Enter.

-- 1. Which vendors appear most often in the catalog?
SELECT vendor, COUNT(*) AS flaws
FROM kev
GROUP BY vendor
ORDER BY flaws DESC
LIMIT 15;

-- 2. How many flaws were added each year?
SELECT substr(date_added, 1, 4) AS year, COUNT(*) AS added
FROM kev
GROUP BY year
ORDER BY year;

-- 3. Share of each vendor's flaws with known ransomware use (vendors with 20+ entries)
SELECT vendor,
       COUNT(*) AS flaws,
       SUM(ransomware = 'Known') AS ransomware_known,
       ROUND(100.0 * SUM(ransomware = 'Known') / COUNT(*), 1) AS pct_ransomware
FROM kev
GROUP BY vendor
HAVING COUNT(*) >= 20
ORDER BY pct_ransomware DESC;

-- 4. Top 20 by current exploit odds (needs an EPSS run)
SELECT cve_id, vendor, product, ROUND(epss * 100, 1) AS epss_pct, cvss_score, date_added
FROM radar
WHERE epss IS NOT NULL
ORDER BY epss DESC
LIMIT 20;

-- 5. Does severity predict exploit odds? Average EPSS by CVSS severity band
SELECT COALESCE(cvss_severity, 'not scored') AS severity,
       COUNT(*) AS flaws,
       ROUND(AVG(epss) * 100, 1) AS avg_epss_pct
FROM radar
GROUP BY severity
ORDER BY avg_epss_pct DESC;

-- 6. How long did vendors' flaws take between NVD publication and CISA listing?
SELECT vendor,
       COUNT(*) AS flaws,
       ROUND(AVG(julianday(date_added) - julianday(published)), 0) AS avg_days_to_kev
FROM radar
WHERE published IS NOT NULL AND published <> ''
GROUP BY vendor
HAVING COUNT(*) >= 10
ORDER BY avg_days_to_kev;

-- 7. EPSS movement: CVEs whose score rose the most between the first and latest run
WITH bounds AS (
  SELECT cve_id, MIN(score_date) AS first_d, MAX(score_date) AS last_d
  FROM epss_history GROUP BY cve_id
)
SELECT b.cve_id,
       ROUND(f.epss * 100, 1) AS first_pct,
       ROUND(l.epss * 100, 1) AS latest_pct,
       ROUND((l.epss - f.epss) * 100, 1) AS change_pts
FROM bounds b
JOIN epss_history f ON f.cve_id = b.cve_id AND f.score_date = b.first_d
JOIN epss_history l ON l.cve_id = b.cve_id AND l.score_date = b.last_d
WHERE b.first_d <> b.last_d
ORDER BY change_pts DESC
LIMIT 20;
