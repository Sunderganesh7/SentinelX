/**
 * Validate untrusted external URLs before rendering in <a href>.
 * Strictly allows only http: and https: protocols to prevent javascript:/data: XSS.
 */
export function safeExternalUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return null
  try {
    const parsed = new URL(rawUrl.trim())
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.href
    }
    return null
  } catch {
    return null
  }
}
