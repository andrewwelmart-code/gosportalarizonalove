const API_BASE_URL = 'https://r-arrow.ru/api/v1';
const NICK_PATTERN = /^[A-Z][a-zA-Z]+_[A-Z][a-zA-Z]+$/;

function jsonResponse(statusCode, payload) {
  return {
    statusCode,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff'
    },
    body: JSON.stringify(payload)
  };
}

exports.handler = async event => {
  if (event.httpMethod === 'OPTIONS') {
    return {
      statusCode: 204,
      headers: {
        'Allow': 'GET, OPTIONS',
        'Cache-Control': 'no-store'
      },
      body: ''
    };
  }
  if (event.httpMethod !== 'GET') {
    return jsonResponse(405, { error: 'Method not allowed' });
  }

  const headers = event.headers || {};
  const environmentToken = String(process.env.R_ARROW_TOKEN || '').trim();
  const requestToken = String(headers['x-r-arrow-token'] || headers['X-R-Arrow-Token'] || '').trim();
  if (requestToken.length > 2048) {
    return jsonResponse(400, { error: 'X-R-Arrow-Token is too long' });
  }
  const token = environmentToken || requestToken;
  if (!token) {
    console.error('[r-arrow] No API token was configured in R_ARROW_TOKEN or X-R-Arrow-Token.');
    return jsonResponse(503, { error: 'r-arrow API token is not configured' });
  }

  const params = event.queryStringParameters || {};
  const action = params.action;
  const serverId = String(params.server_id || '');
  if (!['social', 'check'].includes(action)) {
    return jsonResponse(400, { error: 'Unsupported action' });
  }
  if (!/^[1-9]\d*$/.test(serverId)) {
    return jsonResponse(400, { error: 'server_id must be a positive integer' });
  }

  const upstreamParams = new URLSearchParams({ server_id: serverId });
  let endpoint;
  if (action === 'check') {
    const nick = String(params.nick || '').trim();
    if (nick.length > 32 || !NICK_PATTERN.test(nick)) {
      return jsonResponse(400, { error: 'nick must use the Nick_Name format' });
    }
    upstreamParams.set('nick', nick);
    endpoint = '/access/check';
  } else {
    const perPage = Number(params.per_page || 100);
    if (!Number.isInteger(perPage) || perPage < 1 || perPage > 100) {
      return jsonResponse(400, { error: 'per_page must be between 1 and 100' });
    }
    upstreamParams.set('per_page', String(perPage));
    if (params.search) {
      const search = String(params.search).trim();
      if (search.length > 100) return jsonResponse(400, { error: 'search is too long' });
      upstreamParams.set('search', search);
    }
    endpoint = '/leaders/social';
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  try {
    const upstream = await fetch(API_BASE_URL + endpoint + '?' + upstreamParams.toString(), {
      method: 'GET',
      headers: {
        Authorization: 'Bearer ' + token,
        Accept: 'application/json'
      },
      signal: controller.signal
    });
    const text = await upstream.text();
    let payload;
    try {
      payload = text ? JSON.parse(text) : null;
    } catch {
      console.error('[r-arrow] Upstream returned a non-JSON response (HTTP ' + upstream.status + ').');
      return jsonResponse(502, { error: 'r-arrow returned an invalid JSON response' });
    }
    return jsonResponse(upstream.status, payload);
  } catch (error) {
    if (error && error.name === 'AbortError') {
      return jsonResponse(504, { error: 'r-arrow request timed out' });
    }
    console.error('[r-arrow] Upstream request failed:', error);
    return jsonResponse(502, { error: 'Could not reach r-arrow API' });
  } finally {
    clearTimeout(timeout);
  }
};
