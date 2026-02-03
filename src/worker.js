/**
 * Cloudflare Worker Backend for NSOI Question Review System.
 * This worker handles fetching, approving, rejecting, submitting, and querying questions.
 * It uses two Cloudflare KV namespaces for persistence:
 * - QUESTIONS_KV: Stores question data.
 * - ADMIN_KV: Stores administrator credentials, session tokens, and IP blacklist for enhanced security.
 *
 * Logic for handling submitted .zip files:
 * - If file size > 10KB, it simulates sending an email (to a fixed address).
 * - If file size <= 10KB, it converts the file to Base64 and stores it in QUESTIONS_KV.
 *
 * Functionality:
 * - POST /admin/login: Handles administrator login and sets an authentication cookie.
 * - Authentication middleware: Protects /admin/* routes (except /admin/login) using the authentication cookie.
 * - GET /admin/questions?status=[pending|approved|rejected|all]: Filters questions by status.
 * - GET /admin/download/description/:id: Downloads question description as .md.
 * - GET /admin/download/data/:id: Downloads data package as .zip.
 * - Adds 'submissionDate' field to questions.
 * - Adds 'submitterIp' field to questions to record the submitter's IP address.
 * - NEW: POST /admin/blacklist-ip: Adds an IP to the blacklist.
 * - NEW: POST /admin/unblacklist-ip: Removes an IP from the blacklist.
 * - NEW: GET /admin/blacklist-ips: Lists all blacklisted IPs.
 * - NEW: /submit endpoint checks for blacklisted IPs before processing.
 * - Adds a scheduled task to clean up old, reviewed questions from QUESTIONS_KV.
 * - NEW: POST /admin/change-password: Allows authenticated admins to change their password.
 *
 * IMPORTANT: You must bind TWO KV Namespaces to this Worker:
 * 1. Variable name: QUESTIONS_KV (for question data)
 * KV namespace: [Choose or create your QUESTIONS_KV namespace]
 * 2. Variable name: ADMIN_KV (for admin credentials and sessions, and IP blacklist)
 * KV namespace: [Choose or create your ADMIN_KV namespace]
 *
 * For the daily cleanup, you need to configure a Cron Trigger in your Cloudflare Worker settings:
 * Cloudflare Dashboard -> Your Worker -> Triggers -> Cron Triggers -> Add Cron Trigger.
 * Example: '0 0 * * *' (runs daily at midnight UTC)
 */

// Helper function to convert ArrayBuffer to Base64 string
async function arrayBufferToBase64(buffer) {
    const binary = new Uint8Array(buffer).reduce(
        (data, byte) => data + String.fromCharCode(byte),
        ''
    );
    return btoa(binary);
  }
  
  /**
  * Calculates the SHA-256 hash of a given string.
  * @param {string} message - The string to hash.
  * @returns {Promise<string>} A promise that resolves with the SHA-256 hash in hexadecimal format.
  */
  async function sha256(message) {
    const textEncoder = new TextEncoder();
    const data = textEncoder.encode(message);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const byteArray = Array.from(new Uint8Array(hashBuffer));
    const hexHash = byteArray.map(b => b.toString(16).padStart(2, '0')).join('');
    return hexHash;
  }
  
  /**
  * Common CORS headers for all responses.
  * @returns {Headers} A new Headers object with common CORS settings.
  */
  function getCommonCORSHeaders() {
    const headers = new Headers();
    headers.set('Access-Control-Allow-Origin', 'https://coding.yaoonio.fun'); // Explicitly allow your frontend domain
    headers.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS'); // Explicitly allowed methods
    headers.set('Access-Control-Allow-Headers', 'Content-Type, Authorization'); // Explicitly allowed headers, include Authorization
    headers.set('Access-Control-Allow-Credentials', 'true'); // Crucial for sending and receiving credentials (like Cookies)
    return headers;
  }
  
  /**
  * Helper function to send JSON responses.
  * @param {ResponseInit} options - Response options like status, headers.
  * @param {object} body - The JSON object to send as the response body.
  * @returns {Response} A new Response object.
  */
  function jsonResponse(options, body) {
    const headers = getCommonCORSHeaders();
    headers.set('Content-Type', 'application/json');
    return new Response(JSON.stringify(body), {
        headers: headers,
        ...options,
    });
  }
  
  /**
  * Main event listener for the Worker.
  * Handles incoming fetch requests and routes them to appropriate handlers.
  */
  // addEventListener('fetch', event => {
  //   event.respondWith(handleRequest(event.request));
  // });
  
  /**
  * Scheduled event listener for the Worker.
  * This function will be called by Cloudflare Cron Triggers.
  * It cleans up old, reviewed questions from QUESTIONS_KV.
  */
  addEventListener('scheduled', event => {
    event.waitUntil(handleScheduled(event));
  });
  
  // Admin credentials key prefix in ADMIN_KV (each admin will have a key like 'admin_user:email@example.com')
  const ADMIN_USER_PREFIX = 'admin_user:';
  // IP Blacklist prefix in ADMIN_KV
  const BLACKLIST_IP_PREFIX = 'blacklist_ip:';
  // IP Submission Count prefix in ADMIN_KV
  const IP_SUBMISSION_COUNT_PREFIX = 'ip_submission_count:';
  // JWT expiration time in seconds (10 minutes)
  const JWT_EXPIRATION_SECONDS = 600;

  /**
   * Encodes a string to Base64 URL-safe format.
   * @param {string} str - The string to encode.
   * @returns {string} The Base64 URL-safe encoded string.
   */
  function base64UrlEncode(str) {
    return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
  }

  /**
   * Decodes a Base64 URL-safe string.
   * @param {string} str - The Base64 URL-safe string to decode.
   * @returns {string} The decoded string.
   */
  function base64UrlDecode(str) {
    str = str.replace(/\-/g, '+').replace(/_/g, '/');
    while (str.length % 4) {
      str += '=';
    }
    return atob(str);
  }

  /**
   * Generates a JWT token.
   * @param {object} payload - The payload to include in the JWT.
   * @param {string} secret - The secret key for signing the JWT.
   * @param {number} expiresInSeconds - The expiration time for the JWT in seconds.
   * @returns {Promise<string>} A promise that resolves with the generated JWT.
   */
  async function generateJwt(payload, jwtSecret, expiresInSeconds) {
    const header = {
      alg: 'HS256',
      typ: 'JWT',
    };

    const now = Math.floor(Date.now() / 1000);
    const exp = now + expiresInSeconds;

    const jwtPayload = { ...payload, exp: exp };

    const encodedHeader = base64UrlEncode(JSON.stringify(header));
    const encodedPayload = base64UrlEncode(JSON.stringify(jwtPayload));

    const data = new TextEncoder().encode(encodedHeader + '.' + encodedPayload);
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(jwtSecret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );

    const signature = await crypto.subtle.sign('HMAC', key, data);
    const encodedSignature = base64UrlEncode(String.fromCharCode(...new Uint8Array(signature)));

    return `${encodedHeader}.${encodedPayload}.${encodedSignature}`;
  }

  /**
   * Verifies a JWT token.
   * @param {string} token - The JWT token to verify.
   * @param {string} secret - The secret key for verifying the JWT.
   * @returns {Promise<object|null>} A promise that resolves with the decoded payload if valid, null otherwise.
   */
  async function verifyJwt(token, jwtSecret) {
    const parts = token.split('.');
    if (parts.length !== 3) {
      return null;
    }
    const [encodedHeader, encodedPayload, encodedSignature] = parts;

    const data = new TextEncoder().encode(encodedHeader + '.' + encodedPayload);
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(jwtSecret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );

    const signature = new Uint8Array(Array.from(base64UrlDecode(encodedSignature)).map(char => char.charCodeAt(0)));

    const isValid = await crypto.subtle.verify('HMAC', key, signature, data);

    if (!isValid) {
      return null;
    }

    const payload = JSON.parse(base64UrlDecode(encodedPayload));
    const now = Math.floor(Date.now() / 1000);

    if (payload.exp && payload.exp < now) {
      return null; // Token expired
    }

    return payload;
  } 
  
  /**
  * Initializes default admin credentials if they don't exist in ADMIN_KV.
  * @param {KVNamespace} ADMIN_KV - The ADMIN_KV namespace.
  */
  async function initializeAdminCredentials(env) {
    const defaultAdmins = [
        { email: "admin@mr-onion-blog.fun", password: "=123qweasdzxC" }
    ];
  
    for (const admin of defaultAdmins) {
        const adminKey = ADMIN_USER_PREFIX + admin.email;
        const adminCredsStr = await env.ADMIN_KV.get(adminKey);
        if (!adminCredsStr) {
            const hashedPassword = await sha256(admin.password);
            await env.ADMIN_KV.put(adminKey, JSON.stringify({ email: admin.email, hashedPassword: hashedPassword, canAddAdmin: true }));
            console.log(`Default admin user ${admin.email} initialized in ADMIN_KV.`);
        }
    }
  }
  
  /**
  * Authenticates an incoming request using a session cookie.
  * @param {Request} request - The incoming HTTP request.
  * @param {KVNamespace} ADMIN_KV - The ADMIN_KV namespace.
  * @param {object} env - The Worker's environment variables, including JWT_SECRET.
  * @returns {Promise<string|null>} The admin's email if authenticated, null otherwise.
  */
  async function authenticateAdminRequest(request, env) {
    const authHeader = request.headers.get('Authorization');
    let token = null;

    if (authHeader && authHeader.startsWith('Bearer ')) {
        token = authHeader.substring(7, authHeader.length);
    } else {
        // Fallback to cookie if Authorization header is not present (e.g., for browser-based clients)
        const cookieHeader = request.headers.get('Cookie');
        if (cookieHeader) {
            const cookies = cookieHeader.split(';').map(c => c.trim().split('='));
            const jwtCookie = cookies.find(c => c[0] === 'jwt_token');
            if (jwtCookie && jwtCookie[1]) {
                token = jwtCookie[1];
            }
        }
    }

    if (!token) {
        return null; // Return null if no token found
    }

    try {
        const payload = await verifyJwt(token, env.JWT_SECRET);
        if (payload && payload.email) {
            return payload.email; // Return the admin's email from JWT payload
        }
    } catch (error) {
        console.error("JWT verification error:", error);
    }
    return null; // Return null if not authenticated or verification failed
  }
  
  /**
  * Checks if an IP address is blacklisted.
  * @param {string} ip - The IP address to check.
  * @param {KVNamespace} ADMIN_KV - The ADMIN_KV namespace.
  * @returns {Promise<boolean>} True if the IP is blacklisted, false otherwise.
  */
  async function isIpBlacklisted(ip, env) {
    const blacklisted = await env.ADMIN_KV.get(BLACKLIST_IP_PREFIX + ip);
    return blacklisted !== null;
  }
  
  /**
  * Handles the incoming request, parses the URL, and dispatches to the correct handler.
  * @param {Request} request - The incoming HTTP request.
  * @returns {Promise<Response>} A promise that resolves to a Response object.
  */
  async function handleRequest(request, env) {
    try {
        const url = new URL(request.url);
        const path = url.pathname;
        const method = request.method;
  
        // Initialize admin credentials on first request if not present
        await initializeAdminCredentials(env);
  
        // Preflight requests (CORS)
        if (request.method === 'OPTIONS') {
            const headers = getCommonCORSHeaders();
            headers.set('Access-Control-Max-Age', '86400'); // Cache preflight request results for 24 hours
            return new Response(null, { headers: headers });
        }
  
        // --- Admin Login Route (No authentication required for this route) ---
        if (path === '/admin/login' && method === 'POST') {
            try {
                const { email, password } = await request.json();
                
                const adminCredsStr = await env.ADMIN_KV.get(ADMIN_USER_PREFIX + email); // Fetch specific admin by email
                if (!adminCredsStr) {
                    return jsonResponse({ status: 401 }, { success: false, message: '邮箱或密码错误。' });
                }
                const adminCreds = JSON.parse(adminCredsStr);
  
                if (await sha256(password) === adminCreds.hashedPassword) {
                    const jwtPayload = { email: adminCreds.email, canAddAdmin: adminCreds.canAddAdmin || false };
                    const jwt = await generateJwt(jwtPayload, env.JWT_SECRET, JWT_EXPIRATION_SECONDS);
  
                    const response = jsonResponse({ status: 200 }, { success: true, message: '登录成功！' });
                    // Set HttpOnly and Secure flags for the cookie
                    response.headers.append('Set-Cookie', `jwt_token=${jwt}; HttpOnly; Path=/; Max-Age=${JWT_EXPIRATION_SECONDS}; SameSite=Lax; Secure`);
                    return response;
                } else {
                    return jsonResponse({ status: 401 }, { success: false, message: '邮箱或密码错误。' });
                }
            } catch (error) {
                console.error("Login error:", error);
                return jsonResponse({ status: 500 }, { success: false, message: `登录过程中发生错误: ${error.message || '未知错误'}` });
            }
        }
  
        // --- Authentication Middleware for all other /admin/* routes ---
        if (path.startsWith('/admin/') && path !== '/admin/login') {
            const adminEmail = await authenticateAdminRequest(request, env); // Get admin email
            if (!adminEmail) {
                return jsonResponse({ status: 401 }, { message: '未授权访问。请先登录。' });
            }
            // Store adminEmail in a way accessible by subsequent handlers, e.g., request.headers.set('X-Admin-Email', adminEmail);
            // For simplicity in this Worker, we'll re-authenticate or pass it explicitly where needed.
        }
  
        // --- Authenticated Admin Backend Routes ---
  
        // GET /admin/questions?status=[pending|approved|rejected|all]
        if (path === '/admin/questions' && method === 'GET') {
            const statusFilter = url.searchParams.get('status');
            const listResponse = await env.QUESTIONS_KV.list();
            let allQuestions = [];
  
            // If QUESTIONS_KV is empty, add some initial mock data
            if (listResponse && listResponse.keys && listResponse.keys.length === 0) { 
                const smallFileBase64 = btoa('This is a small dummy file content.'); 
                const initialQuestions = [
                    { _id: "q1", questionTitle: "两数之和", questionAuthor: "张三", questionDifficulty: "easy", status: "pending", email: "user1@example.com", dataPackageName: "q1_data.zip", dataPackageContentBase64: smallFileBase64, comment: "", questionDescription: "# 两数之和\n给定一个整数数组 nums 和一个整数目标值 target，请你在该数组中找出和为目标值 target 的那两个整数，并返回它们的数组下标。\n\n你可以假设每种输入只会对应一个答案。但是，数组中同一个元素在答案里不能重复出现。\n\n你可以按任意顺序返回答案。\n\n## 示例\n\n输入：`nums = [2,7,11,15], target = 9`\n输出：`[0,1]`\n解释：因为 `nums[0] + nums[1] == 9` ，所以我们返回 `[0, 1]`。\n", submissionDate: new Date().toISOString(), submitterIp: "192.168.1.1" },
                    { _id: "q2", questionTitle: "最长回文子串", questionAuthor: "李四", questionDifficulty: "medium", status: "pending", email: "user2@example.com", dataPackageName: "q2_data.zip", dataPackageContentBase64: smallFileBase64, comment: "", questionDescription: "# 最长回文子串\n给你一个字符串 s，找到 s 中最长的回文子串。\n\n## 示例\n\n输入：`s = \"babad\"`\n输出：`\"bab\"`\n解释：`\"aba\"` 同样是符合题意的答案。\n", submissionDate: new Date().toISOString(), submitterIp: "192.168.1.2" },
                    { _id: "q3", questionTitle: "KMP算法", questionAuthor: "王五", questionDifficulty: "df", status: "pending", email: "user1@example.example.com", dataPackageName: "q3_data.zip", dataPackageContentBase64: smallFileBase64, comment: "", questionDescription: "# KMP算法\n实现KMP字符串匹配算法。\n\n## 示例\n\n输入：`text = \"ababaabab\", pattern = \"aba\"`\n输出：`[0, 2, 4]`\n解释：模式串在文本串中出现的起始索引。\n", submissionDate: new Date().toISOString(), submitterIp: "192.168.1.3" },
                    { _id: "q4", questionTitle: "已审核题目示例", questionAuthor: "赵六", questionDifficulty: "easy", status: "approved", email: "user3@example.com", dataPackageName: "q4_data.zip", dataPackageContentBase64: smallFileBase64, comment: "内容质量好，已通过。", questionDescription: "# 已审核题目\n这是一个已通过审核的题目示例。\n", submissionDate: new Date(Date.now() - 20 * 24 * 60 * 60 * 1000).toISOString(), submitterIp: "203.0.113.10" }, // 20 days ago
                    { _id: "q5", questionTitle: "已拒绝题目示例", questionAuthor: "孙七", questionDifficulty: "medium", status: "rejected", email: "user4@example.com", dataPackageName: "q5_data.zip", dataPackageContentBase64: smallFileBase64, comment: "格式不规范，已拒绝。", questionDescription: "# 已拒绝题目\n这是一个已拒绝审核的题目示例。\n", submissionDate: new Date(Date.now() - 16 * 24 * 60 * 60 * 1000).toISOString(), submitterIp: "203.0.113.11" } // 16 days ago
                ];
                for (const q of initialQuestions) {
                    await env.QUESTIONS_KV.put(q._id, JSON.stringify(q));
                    allQuestions.push(q);
                }
                console.log("QUESTIONS_KV is empty, seeded with initial questions.");
            } else if (listResponse && listResponse.keys) {
                // Iterate over all keys and get corresponding question data
                for (const key of listResponse.keys) {
                    const questionStr = await env.QUESTIONS_KV.get(key.name);
                    if (questionStr) {
                        allQuestions.push(JSON.parse(questionStr));
                    }
                }
            }
  
            // Filter questions based on status
            let filteredQuestions = allQuestions;
            if (statusFilter && statusFilter !== 'all') {
                filteredQuestions = allQuestions.filter(q => q.status === statusFilter);
            }
            
            return jsonResponse({ status: 200 }, { questions: filteredQuestions });
        }
  
        // POST /admin/approve/:id
        if (path.startsWith('/admin/approve/') && method === 'POST') {
            const id = path.split('/').pop();
            if (!id) {
                return jsonResponse({ status: 400 }, { message: '题目 ID 缺失。' });
            }
  
            const requestBody = await request.json();
            const comment = requestBody.comment || '';
  
            const questionStr = await env.QUESTIONS_KV.get(id);
            if (questionStr) {
                const question = JSON.parse(questionStr);
                question.status = 'approved';
                question.comment = comment;
                await env.QUESTIONS_KV.put(id, JSON.stringify(question));
                console.log(`Question ${id} approved and updated in QUESTIONS_KV with comment: "${comment}"`);
                return jsonResponse({ status: 200 }, { message: `题目 ${id} 已成功通过审核。意见: ${comment}` });
            } else {
                return jsonResponse({ status: 404 }, { message: '题目未找到。' });
            }
        }
  
        // POST /admin/reject/:id
        if (path.startsWith('/admin/reject/') && method === 'POST') {
            const id = path.split('/').pop();
            if (!id) {
                return jsonResponse({ status: 400 }, { message: '题目 ID 缺失。' });
            }
  
            const requestBody = await request.json();
            const comment = requestBody.comment || '';
  
            const questionStr = await env.QUESTIONS_KV.get(id);
            if (questionStr) {
                const question = JSON.parse(questionStr);
                question.status = 'rejected';
                question.comment = comment;
                await env.QUESTIONS_KV.put(id, JSON.stringify(question));
                console.log(`Question ${id} rejected and updated in QUESTIONS_KV with comment: "${comment}"`);
                return jsonResponse({ status: 200 }, { message: `题目 ${id} 已成功拒绝。意见: ${comment}` });
            } else {
                return jsonResponse({ status: 404 }, { message: '题目未找到。' });
            }
        }
  
        // POST /admin/soft-delete/:id
        if (path.startsWith('/admin/soft-delete/') && method === 'POST') {
            const id = path.split('/').pop();
            if (!id) {
                return jsonResponse({ status: 400 }, { message: '题目 ID 缺失。' });
            }
  
            const questionStr = await env.QUESTIONS_KV.get(id);
            if (questionStr) {
                const question = JSON.parse(questionStr);
                
                // Perform soft delete: retain ID, status, and title, clear other sensitive/large fields
                const softDeletedQuestion = {
                    _id: question._id,
                    questionTitle: question.questionTitle, // Keep title for identification
                    status: 'deleted', // Set status to 'deleted'
                    comment: question.comment || '题目已被管理员删除。', // Keep existing comment or add a default one
                    submissionDate: question.submissionDate, // Keep submission date for historical context
                    // Clear other fields
                    ojName: '',
                    uid: '',
                    email: '',
                    awards: '',
                    questionAuthor: '',
                    questionDifficulty: '',
                    questionDescription: '',
                    dataPackageName: '',
                    dataPackageContentBase64: null,
                    submitterIp: ''
                };
  
                await env.QUESTIONS_KV.put(id, JSON.stringify(softDeletedQuestion));
                console.log(`Question ${id} soft-deleted and updated in QUESTIONS_KV.`);
                return jsonResponse({ status: 200 }, { message: `题目 ${id} 已成功删除。` });
            } else {
                return jsonResponse({ status: 404 }, { message: '题目未找到。' });
            }
        }
  
        // GET /admin/download/description/:id
        if (path.startsWith('/admin/download/description/') && method === 'GET') {
            const id = path.split('/').pop();
            if (!id) {
                return jsonResponse({ status: 400 }, { message: '题目 ID 缺失。' });
            }
  
            const questionStr = await env.QUESTIONS_KV.get(id);
            if (questionStr) {
                const question = JSON.parse(questionStr);
                const description = question.questionDescription || '';
                const headers = getCommonCORSHeaders(); // Get common CORS headers
                headers.set('Content-Type', 'text/markdown; charset=utf-8');
                headers.set('Content-Disposition', `attachment; filename="${question.questionTitle || 'description'}.md"`);
                return new Response(description, { headers: headers }); // Use common headers
            } else {
                return jsonResponse({ status: 404 }, { message: '题目描述未找到。' });
            }
        }
  
        // GET /admin/download/data/:id
        if (path.startsWith('/admin/download/data/') && method === 'GET') {
            const id = path.split('/').pop();
            if (!id) {
                return jsonResponse({ status: 400 }, { message: '题目 ID 缺失。' });
            }
  
            const questionStr = await env.QUESTIONS_KV.get(id);
            if (questionStr) {
                const question = JSON.parse(questionStr);
                const base64Content = question.dataPackageContentBase64;
                const fileName = question.dataPackageName || `${question.questionTitle || 'data'}.zip`;
  
                if (base64Content) {
                    try {
                        const binaryString = atob(base64Content);
                        const len = binaryString.length;
                        const bytes = new Uint8Array(len);
                        for (let i = 0; i < len; i++) {
                            bytes[i] = binaryString.charCodeAt(i);
                        }
                        const blob = new Blob([bytes], { type: 'application/zip' });
                        const headers = getCommonCORSHeaders(); // Get common CORS headers
                        headers.set('Content-Type', 'application/zip');
                        headers.set('Content-Disposition', `attachment; filename="${fileName}"`);
                        return new Response(blob, { headers: headers }); // Use common headers
                    } catch (e) {
                        console.error("Error decoding base64 for data package:", e);
                        return jsonResponse({ status: 500 }, { message: '数据包解码失败。' });
                    }
                } else {
                    return jsonResponse({ status: 404 }, { message: '数据包未找到或文件过大未存储。' });
                }
            } else {
                return jsonResponse({ status: 404 }, { message: '题目未找到。' });
            }
        }
  
        // NEW: POST /admin/blacklist-ip
        if (path === '/admin/blacklist-ip' && method === 'POST') {
            const { ip } = await request.json();
            if (!ip) {
                return jsonResponse({ status: 400 }, { message: 'IP 地址缺失。' });
            }
            await env.ADMIN_KV.put(BLACKLIST_IP_PREFIX + ip, "true"); // Store IP in blacklist
            return jsonResponse({ status: 200 }, { message: `IP 地址 ${ip} 已加入黑名单。` });
        }
  
        // NEW: POST /admin/unblacklist-ip
        if (path === '/admin/unblacklist-ip' && method === 'POST') {
            const { ip } = await request.json();
            if (!ip) {
                return jsonResponse({ status: 400 }, { message: 'IP 地址缺失。' });
            }
            await env.ADMIN_KV.delete(BLACKLIST_IP_PREFIX + ip); // Remove IP from blacklist
            return jsonResponse({ status: 200 }, { message: `IP 地址 ${ip} 已从黑名单移除。` });
        }
  
        // NEW: GET /admin/blacklist-ips
        if (path === '/admin/blacklist-ips' && method === 'GET') {
            const listResponse = await env.ADMIN_KV.list({ prefix: BLACKLIST_IP_PREFIX });
            const blacklistedIps = listResponse.keys.map(key => key.name.replace(BLACKLIST_IP_PREFIX, ''));
            return jsonResponse({ status: 200 }, { ips: blacklistedIps });
        }
  
        // NEW: POST /admin/change-password
        if (path === '/admin/change-password' && method === 'POST') {
            try {
                const { currentPassword, newPassword } = await request.json();
  
                if (!currentPassword || !newPassword) {
                    return jsonResponse({ status: 400 }, { success: false, message: '当前密码和新密码都不能为空。' });
                }
  
                // Get admin email from authentication middleware result
                const adminEmail = await authenticateAdminRequest(request, env.ADMIN_KV);
                if (!adminEmail) {
                    return jsonResponse({ status: 401 }, { success: false, message: '未授权访问。请重新登录。' });
                }
  
                const adminCredsStr = await env.ADMIN_KV.get(ADMIN_USER_PREFIX + adminEmail);
                if (!adminCredsStr) {
                    return jsonResponse({ status: 404 }, { success: false, message: '管理员账户未找到。' });
                }
                const adminCreds = JSON.parse(adminCredsStr);
  
                if (adminCreds.hashedPassword !== currentPassword) {
                    return jsonResponse({ status: 401 }, { success: false, message: '当前密码不正确。' });
                }
  
                if (adminCreds.hashedPassword === newPassword) {
                    return jsonResponse({ status: 400 }, { success: false, message: '新密码不能与当前密码相同。' });
                }
  
                adminCreds.hashedPassword = newPassword;
                await env.ADMIN_KV.put(ADMIN_USER_PREFIX + adminEmail, JSON.stringify(adminCreds));
  
                return jsonResponse({ status: 200 }, { success: true, message: '密码修改成功！' });
  
            } catch (error) {
                console.error("Change password error:", error);
                return jsonResponse({ status: 500 }, { success: false, message: `修改密码过程中发生错误: ${error.message || '未知错误'}` });
            }
        }
  
        // NEW: POST /admin/add-admin
        if (path === '/admin/add-admin' && method === 'POST') {
            try {
                const { email, password } = await request.json();

                if (!email || !password) {
                    return jsonResponse({ status: 400 }, { success: false, message: '邮箱和密码都不能为空。' });
                }

                const adminKey = ADMIN_USER_PREFIX + email;
                const existingAdmin = await env.ADMIN_KV.get(adminKey);
                if (existingAdmin) {
                    return jsonResponse({ status: 409 }, { success: false, message: '该邮箱已被注册为管理员。' });
                }

                const hashedPassword = await sha256(password);
                await env.ADMIN_KV.put(adminKey, JSON.stringify({ email: email, hashedPassword: hashedPassword, canAddAdmin: true }));

                return jsonResponse({ status: 200 }, { success: true, message: `管理员 ${email} 添加成功！` });

            } catch (error) {
                console.error("Add admin error:", error);
                return jsonResponse({ status: 500 }, { success: false, message: `添加管理员过程中发生错误: ${error.message || '未知错误'}` });
            }
        }

        // NEW: POST /admin/batch-add-questions
        if (path === '/admin/batch-add-questions' && method === 'POST') {
            try {
                const { count } = await request.json();
                if (typeof count !== 'number' || count < 1 || count > 100) {
                    return jsonResponse({ status: 400 }, { success: false, message: '题目数量必须是 1 到 100 之间的数字。' });
                }
  
                const generatedIds = [];
                const difficulties = ['easy', 'medium', 'hard', 'qwe', 'df', 'noi', 'ctsc'];
                const statuses = ['pending', 'approved', 'rejected'];
                const authors = ['测试用户A', '测试用户B', '测试用户C'];
  
                for (let i = 0; i < count; i++) {
                    const newQuestionId = crypto.randomUUID();
                    const randomDifficulty = difficulties[Math.floor(Math.random() * difficulties.length)];
                    const randomStatus = statuses[Math.floor(Math.random() * statuses.length)];
                    const randomAuthor = authors[Math.floor(Math.random() * authors.length)];
                    const submissionDate = new Date(Date.now() - Math.floor(Math.random() * 30) * 24 * 60 * 60 * 1000).toISOString(); // Random date within last 30 days
  
                    const mockQuestion = {
                        _id: newQuestionId,
                        ojName: `OJ_${i + 1}`,
                        uid: `UID_${i + 1}`,
                        email: `test${i + 1}@example.com`,
                        awards: `测试奖项${i % 3}`,
                        questionTitle: `测试题目 ${i + 1} - ${randomDifficulty} - ${randomStatus}`,
                        questionAuthor: randomAuthor,
                        questionDifficulty: randomDifficulty,
                        questionDescription: `# 测试题目 ${i + 1}\n这是一个用于批量测试的题目描述。难度：${randomDifficulty}，状态：${randomStatus}。`,
                        dataPackageName: `test_data_${i + 1}.zip`,
                        dataPackageContentBase64: btoa('This is a dummy data package for testing.'), // Small dummy content
                        status: randomStatus,
                        comment: randomStatus === 'rejected' ? '这是一个测试拒绝意见。' : '',
                        submitterIp: `192.168.0.${i + 1}`
                    };
                    await env.QUESTIONS_KV.put(newQuestionId, JSON.stringify(mockQuestion));
                    generatedIds.push(newQuestionId);
                }
  
                return jsonResponse({ status: 200 }, { success: true, message: `成功生成 ${count} 个题目。`, generatedIds: generatedIds });
  
            } catch (error) {
                console.error("Batch add questions error:", error);
                return jsonResponse({ status: 500 }, { success: false, message: `批量增加题目过程中发生错误: ${error.message || '未知错误'}` });
            }
        }
  
        // NEW: POST /admin/batch-add-questions
        if (path === '/admin/batch-add-questions' && method === 'POST') {
            try {
                const { count } = await request.json();
                if (typeof count !== 'number' || count < 1 || count > 100) {
                    return jsonResponse({ status: 400 }, { success: false, message: '题目数量必须是 1 到 100 之间的数字。' });
                }
  
                const generatedIds = [];
                const difficulties = ['easy', 'medium', 'hard', 'qwe', 'df', 'noi', 'ctsc'];
                const statuses = ['pending', 'approved', 'rejected'];
                const authors = ['测试用户A', '测试用户B', '测试用户C'];
  
                for (let i = 0; i < count; i++) {
                    const newQuestionId = crypto.randomUUID();
                    const randomDifficulty = difficulties[Math.floor(Math.random() * difficulties.length)];
                    const randomStatus = statuses[Math.floor(Math.random() * statuses.length)];
                    const randomAuthor = authors[Math.floor(Math.random() * authors.length)];
                    const submissionDate = new Date(Date.now() - Math.floor(Math.random() * 30) * 24 * 60 * 60 * 1000).toISOString(); // Random date within last 30 days
  
                    const mockQuestion = {
                        _id: newQuestionId,
                        email: `admin@mr-onion-blog.fun`,
                        questionTitle: `测试题目 ${i + 1}`,
                        questionAuthor: 'Admin',
                        questionDifficulty: 'easy',
                        questionDescription: `# 测试题目 ${i + 1}\n这是一个用于批量测试的题目描述。`,
                        status: 'pending',
                        comment: '',
                        submitterIp: `127.0.0.1`
                    };
                    await env.QUESTIONS_KV.put(newQuestionId, JSON.stringify(mockQuestion));
                    generatedIds.push(newQuestionId);
                }
  
                return jsonResponse({ status: 200 }, { success: true, message: `成功生成 ${count} 个题目。`, generatedIds: generatedIds });
  
            } catch (error) {
                console.error("Batch add questions error:", error);
                return jsonResponse({ status: 500 }, { success: false, message: `批量增加题目过程中发生错误: ${error.message || '未知错误'}` });
            }
        }
  
  
        // NEW: GET /admin/suspicious-ips
        if (path === '/admin/suspicious-ips' && method === 'GET') {
            try {
                const suspiciousIps = [];
                const today = new Date();
                const todayDateString = `${today.getFullYear()}-${(today.getMonth() + 1).toString().padStart(2, '0')}-${today.getDate().toString().padStart(2, '0')}`;
                const threshold = 10; // Define the submission threshold
  
                const listResponse = await env.ADMIN_KV.list({ prefix: IP_SUBMISSION_COUNT_PREFIX });
  
                for (const key of listResponse.keys) {
                    // Key format: ip_submission_count:<IP_ADDRESS>:<DATE_YYYY-MM-DD>
                    const parts = key.name.split(':');
                    if (parts.length === 3 && parts[2] === todayDateString) { // Only consider today's counts
                        const ip = parts[1];
                        const count = parseInt(await env.ADMIN_KV.get(key.name) || '0', 10);
                        if (count >= threshold) {
                            // Check if already blacklisted to avoid redundant alerts for already blacklisted IPs
                            if (!(await isIpBlacklisted(ip, env))) {
                                suspiciousIps.push({ ip: ip, count: count });
                            }
                        }
                    }
                }
                return jsonResponse({ status: 200 }, { success: true, ips: suspiciousIps });
            } catch (error) {
                console.error("Error fetching suspicious IPs:", error);
                return jsonResponse({ status: 500 }, { success: false, message: `获取可疑 IP 失败: ${error.message || '未知错误'}` });
            }
        }
  
  
        // --- Frontend Submission/Query Routes (No authentication required) ---
  
        // POST /submit
        if (path === '/submit' && method === 'POST') {
            try {
                const formData = await request.formData();
                const newQuestionId = crypto.randomUUID();
  
                const dataPackageFile = formData.get('dataPackage');
  
                if (!formData.get('ojName') || !formData.get('uid') || !formData.get('email') || !formData.get('questionTitle') || !formData.get('questionAuthor') || !formData.get('questionDescription')) {
                    return jsonResponse({ status: 400 }, { message: '所有必填字段不能为空。' });
                }
                if (!dataPackageFile || dataPackageFile.size === 0) {
                     return jsonResponse({ status: 400 }, { message: '请上传数据包文件。' });
                }
  
                // Get the submitter's IP address from the request headers
                const submitterIp = request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For') || request.headers.get('X-Real-IP') || 'Unknown';
  
                // NEW: Check if IP is blacklisted
                if (await isIpBlacklisted(submitterIp, env)) {
                    console.warn(`[SUBMIT] Rejected submission from blacklisted IP: ${submitterIp}`);
                    return jsonResponse({ status: 403 }, { message: '您的IP地址已被列入黑名单，禁止提交。' });
                }
  
                // NEW: Track IP submission count
                const today = new Date();
                const todayDateString = `${today.getFullYear()}-${(today.getMonth() + 1).toString().padStart(2, '0')}-${today.getDate().toString().padStart(2, '0')}`;
                const ipCountKey = IP_SUBMISSION_COUNT_PREFIX + submitterIp + ':' + todayDateString;
                let currentCount = parseInt(await env.ADMIN_KV.get(ipCountKey) || '0', 10);
                currentCount++;
                // Set expiration for 24 hours + a buffer (e.g., 2 hours) to ensure it covers the full day
                const expirationTtl = 24 * 60 * 60 + 2 * 60 * 60; // 26 hours in seconds
                await env.ADMIN_KV.put(ipCountKey, currentCount.toString(), { expirationTtl: expirationTtl });
                console.log(`[SUBMIT] IP ${submitterIp} submission count for ${todayDateString}: ${currentCount}`);
  
                let newQuestion = {
                    _id: newQuestionId,
                    ojName: formData.get('ojName'),
                    uid: formData.get('uid'),
                    email: formData.get('email'),
                    awards: formData.get('awards') || '',
                    questionTitle: formData.get('questionTitle'),
                    questionAuthor: formData.get('questionAuthor'),
                    questionDifficulty: formData.get('questionDifficulty'),
                    questionDescription: formData.get('questionDescription'),
                    dataPackageName: dataPackageFile.name,
                    dataPackageContentBase64: null,
                    status: 'pending',
                    submissionDate: new Date().toISOString(), // Add submission date
                    comment: "",
                    submitterIp: submitterIp // Store the submitter's IP address
                };
  
                const TEN_KB = 1024 * 10;
                console.log(`[SUBMIT] Submitted file name: ${dataPackageFile.name}`);
                console.log(`[SUBMIT] Submitted file size: ${dataPackageFile.size} bytes`);
                console.log(`[SUBMIT] 10KB threshold: ${TEN_KB} bytes`);
                console.log(`[SUBMIT] Submitter IP: ${submitterIp}`);
  
  
                if (dataPackageFile.size > TEN_KB) {
                    console.log("[SUBMIT] File size is greater than 10KB. Simulating email.");
                    await env.QUESTIONS_KV.put(newQuestionId, JSON.stringify(newQuestion));
                    await sendNewProblemNotification(newQuestion.questionTitle, newQuestionId, env); // 发送邮件通知，传入 env
                    return jsonResponse({ status: 200 }, { message: '题目提交成功！数据包文件过大（超过10KB），已通知管理员进行手动处理。您的题目ID是: ' + newQuestionId });
                } else {
                    console.log("[SUBMIT] File size is 10KB or less. Storing Base64 in KV.");
                    const fileBuffer = await dataPackageFile.arrayBuffer();
                    const fileBase64 = await arrayBufferToBase64(fileBuffer);
                    newQuestion.dataPackageContentBase64 = fileBase64;
  
                    await env.QUESTIONS_KV.put(newQuestionId, JSON.stringify(newQuestion));
                    console.log(`New question ${newQuestionId} submitted and saved to QUESTIONS_KV with Base64 content.`);
                    await sendNewProblemNotification(newQuestion.questionTitle, newQuestionId, env); // 发送邮件通知，传入 env
                    return jsonResponse({ status: 200 }, { message: '题目提交成功，请等待审核！您的题目ID是: ' + newQuestionId });
                }
  
            } catch (error) {
                console.error("Error submitting question:", error);
                return jsonResponse({ status: 500 }, { message: `题目提交失败: ${error.message || '未知错误'}` });
            }
        }
  
        // GET /query
        if (path === '/query' && method === 'GET') {
            const questionId = url.searchParams.get('id');
            if (!questionId) {
                return jsonResponse({ status: 400 }, { message: '查询题目 ID 缺失。' });
            }
  
            try {
                const questionStr = await env.QUESTIONS_KV.get(questionId);
                if (questionStr) {
                    const question = JSON.parse(questionStr);
                    // Return to user without Base64 file content and IP address to reduce payload and protect privacy
                    const { dataPackageContentBase64, submitterIp, ...questionWithoutSensitiveData } = question;
                    return jsonResponse({ status: 200 }, { message: `已找到题目 ${questionId}。`, question: questionWithoutSensitiveData });
                } else {
                    return jsonResponse({ status: 404 }, { message: `未找到 ID 为 ${questionId} 的题目。` });
                }
  
            } catch (error) {
                console.error("Error querying question by ID:", error);
                return jsonResponse({ status: 500 }, { message: `查询失败: ${error.message || '未知错误'}` });
            }
        }
  
        // Unmatched routes
        return jsonResponse({ status: 404 }, { message: 'Not Found' });
  
    } catch (error) {
        // Catch all unhandled errors and return them in JSON format
        console.error("Unhandled error in Worker:", error);
        return jsonResponse({ status: 500 }, { message: `内部服务器错误: ${error.message || '未知错误'}` });
    }
  }
  
  /**
  * Handles scheduled events (Cron Triggers) for cleaning up old questions.
  * @param {ScheduledEvent} event - The scheduled event object.
  */
  async function handleScheduled(event, env) {
    console.log(`[Scheduled Task] Running cleanup at ${event.scheduledTime}`);
    const twentyFourHoursInMs = 24 * 60 * 60 * 1000;
    const fifteenDaysInMs = 15 * twentyFourHoursInMs;
    const now = Date.now();
  
    try {
        let listResponse = await env.QUESTIONS_KV.list(); // Operate only on QUESTIONS_KV
        let keysToDelete = [];
  
        for (const key of listResponse.keys) {
            // No need to skip ADMIN_CREDS_KEY or SESSION_TOKEN_PREFIX here, as this function only operates on QUESTIONS_KV.
            // If there were other non-question keys in QUESTIONS_KV, they would be skipped by checking 'question.submissionDate'.
  
            const questionStr = await env.QUESTIONS_KV.get(key.name);
            if (questionStr) {
                const question = JSON.parse(questionStr);
                const submissionDate = new Date(question.submissionDate).getTime();
  
                // Check if the question has been reviewed (approved or rejected)
                const isReviewed = question.status === 'approved' || question.status === 'rejected';
  
                // Check if the submission date is older than 15 days
                const isOlderThan15Days = (now - submissionDate) > fifteenDaysInMs;
  
                if (isReviewed && isOlderThan15Days) {
                    keysToDelete.push(key.name);
                    console.log(`[Cleanup] Marking question ${key.name} (Title: "${question.questionTitle}", Status: ${question.status}, Submitted: ${question.submissionDate}) for deletion.`);
                }
            }
        }
  
        if (keysToDelete.length > 0) {
            console.log(`[Cleanup] Deleting ${keysToDelete.length} old reviewed questions.`);
            for (const key of keysToDelete) {
                await env.QUESTIONS_KV.delete(key);
            }
            console.log('[Cleanup] Cleanup complete.');
        } else {
            console.log('[Cleanup] No old reviewed questions to delete.');
        }
  
    } catch (error) {
        console.error('[Cleanup Error] Failed to run scheduled cleanup:', error);
    }
  }
  
  async function sendNewProblemNotification(problemTitle, problemId, env) {
    const RESEND_FROM_EMAIL = 'noreply@mr-onion-blog.fun'; // 请替换为您的验证过的发件人邮箱
    const RESEND_TO_EMAIL = ['admin@mr-onion-blog.fun', 'yu@mr-onion-blog.fun']; // 请替换为您的收件人邮箱数组
  
    if (!env.RESEND_API_KEY) {
      console.error('Resend API Key is not set.');
      return;
    }
  
    try {
      const response = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${RESEND_API_KEY}`,
        },
        body: JSON.stringify({
          from: RESEND_FROM_EMAIL,
          to: RESEND_TO_EMAIL,
          subject: `新题目提交: ${problemTitle}`,
          html: `<p>新题目 <strong>${problemTitle}</strong> (ID: ${problemId}) 已提交。</p>`,
        }),
      });
  
      const data = await response.json();
      if (response.ok) {
        console.log('邮件发送成功:', data);
      } else {
        console.error('邮件发送失败:', data);
      }
    } catch (error) {
      console.error('发送邮件时发生错误:', error);
    }
  }

// Import necessary modules for static asset serving
import { getAssetFromKV } from '@cloudflare/kv-asset-handler';

// Main event listener for the Worker (re-added to handle both API and static assets)

async function handleEvent(request, env) {
    const url = new URL(request.url);

    // Check if the request path starts with /admin or /submit or /query, indicating an API call
    if (url.pathname.startsWith('/admin') || url.pathname === '/submit' || url.pathname === '/query') {
        // Handle API requests using the existing backend logic
        return handleRequest(request, env);
    }

    // Otherwise, serve static assets
    try {
        return await getAssetFromKV(request, {
            mapRequestToAsset: request => {
                const parsedUrl = new URL(request.url);
                let pathname = parsedUrl.pathname;

                // If the path ends with /, append index.html
                if (pathname.endsWith('/')) {
                    pathname = 'index.html';
                }
                // If the path doesn't have a file extension and it's not a known API path,
                // assume it's a client-side route and serve index.html for SPA routing.
                else if (!pathname.includes('.') && !(pathname.startsWith('/admin') || pathname === '/submit' || pathname === '/query')) {
                    pathname = '/index.html';
                }
                
                parsedUrl.pathname = pathname;
                return new Request(parsedUrl.toString(), request);
            }
        });
    } catch (e) {
        // If an asset is not found, try to serve index.html for SPA routing
        try {
            const notFoundResponse = await getAssetFromKV(event, {
                mapRequestToAsset: request => new Request(`${new URL(request.url).origin}/index.html`, request),
            });
            // Customize 404 response for SPA
            return new Response(notFoundResponse.body, { ...notFoundResponse, status: 404 });
        } catch (innerError) {
            return new Response(`Error serving static assets or handling API: ${innerError.message || 'Unknown error'}`, { status: 500 });
        }
    }
}

export default {
    async fetch(request, env, ctx) {
        // Make env available globally to the existing worker functions
        // This is a common pattern for Cloudflare Workers to access KV namespaces etc.
        globalThis.QUESTIONS_KV = env.QUESTIONS_KV;
        globalThis.ADMIN_KV = env.ADMIN_KV;
        globalThis.JWT_SECRET = env.JWT_SECRET;
        globalThis.RESEND_API_KEY = env.RESEND_API_KEY;

        return handleEvent(request, env);
    },
    async scheduled(event, env, ctx) {
        // Make env available globally for scheduled tasks
        globalThis.QUESTIONS_KV = env.QUESTIONS_KV;
        globalThis.ADMIN_KV = env.ADMIN_KV;
        globalThis.JWT_SECRET = env.JWT_SECRET;
        globalThis.RESEND_API_KEY = env.RESEND_API_KEY;

        await handleScheduled(event);
    },
};
