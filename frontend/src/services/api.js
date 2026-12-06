const API_BASE = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000';
function requestHeaders(token, includeJson = false){const headers={};if(includeJson)headers['Content-Type']='application/json';if(token)headers.Authorization=`Bearer ${token}`;return headers;}
async function readResponse(response){const body=await response.json().catch(()=>({}));if(!response.ok){const detail=Array.isArray(body.detail)?body.detail.map(issue=>{const field=Array.isArray(issue.loc)?issue.loc[issue.loc.length-1]:'';return field?`${field}: ${issue.msg}`:issue.msg;}).join('; '):body.detail;throw new Error(detail||`Request failed (${response.status})`);}return body;}
export async function apiGet(path,token){return readResponse(await fetch(`${API_BASE}${path}`,{headers:requestHeaders(token)}));}
export async function apiPost(path,payload,token){return readResponse(await fetch(`${API_BASE}${path}`,{method:'POST',headers:requestHeaders(token,true),body:JSON.stringify(payload)}));}
export async function apiPut(path,payload,token){return readResponse(await fetch(`${API_BASE}${path}`,{method:'PUT',headers:requestHeaders(token,true),body:JSON.stringify(payload)}));}
export async function apiDelete(path,token){return readResponse(await fetch(`${API_BASE}${path}`,{method:'DELETE',headers:requestHeaders(token)}));}
export function reportUrl(days,atm){const u=new URL(`${API_BASE}/reports/security.pdf`);u.searchParams.set('days',days);if(atm)u.searchParams.set('atm_id',atm);return u.toString();}
export {API_BASE};
