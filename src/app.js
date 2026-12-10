const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const morgan = require("morgan");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const cookieParser = require("cookie-parser");
const jwt = require("jsonwebtoken");
const { rateLimit } = require("express-rate-limit");
const multer = require("multer");
const fs = require("fs");
const fsp = require("fs/promises");
const path = require("path");
const pool = require("./db");
const { sendRegistrationCredentials, sendPasswordRecovery, sendApprovalCertificate, sendReviewObservations, sendRenewalActivation } = require("./mailer");
const { createApprovalSeal, generateCedulaRet } = require("./cedula");
const { S3_PREFIX, validKey: isS3Key, putObject: putS3Object, getObject: getS3Object, deleteObject: deleteS3Object } = require("./s3");
const { STATE_REPORTS, APP_REPORTS, queryReport, buildWorkbook } = require("./reports");
const { assessLogin } = require("./recaptcha");
const { validityBaseDate, renewalCondition, concludedCondition, currentPendingCondition, currentRenewalCondition, statusCase } = require("./status");

const decodeLegacyHtmlEntities = (value) => {
  if (typeof value !== "string") return value;
  const entities = {
    amp: "&", aacute: "\u00e1", eacute: "\u00e9", iacute: "\u00ed", oacute: "\u00f3", uacute: "\u00fa",
    Aacute: "\u00c1", Eacute: "\u00c9", Iacute: "\u00cd", Oacute: "\u00d3", Uacute: "\u00da",
    ntilde: "\u00f1", Ntilde: "\u00d1", uuml: "\u00fc", Uuml: "\u00dc",
  };
  return value
    .replace(/&iacutestica/gi, "\u00edstica")
    .replace(/&([A-Za-z]+);/g, (match, entity) => entities[entity] ?? match)
    .trim();
};

const validApprovalToken = (value) => /^\d{13}\.[a-f0-9]{64}$/i.test(value) || /^[A-Za-z0-9_-]{64,256}$/.test(value);

const app = express();
app.set("trust proxy", "loopback");
const uploadsRoot = path.resolve(__dirname, "../uploads");
const temporaryUploads = path.join(uploadsRoot, "tmp");
fs.mkdirSync(temporaryUploads, { recursive: true });
const safeDownloadName = (value) => String(value || "archivo").replace(/[^A-Za-z0-9._-]/g, "-");
const legacyDocumentUrl = (storedPath) => {
  const cleanPath = String(storedPath || "").trim().replace(/^\.\//, "").replaceAll("\\", "/");
  if (!cleanPath || cleanPath.startsWith("/") || cleanPath.includes("..") || /[\0\r\n]/.test(cleanPath) || /^[a-z]+:/i.test(cleanPath)) {
    throw Object.assign(new Error("Ruta de archivo antiguo no válida"), { status: 400 });
  }
  const baseUrl = String(process.env.LEGACY_DOCUMENTS_BASE_URL || "/documentos").replace(/\/$/, "");
  return `${baseUrl}/${cleanPath.split("/").map(encodeURIComponent).join("/")}`;
};
const sendStoredObject = async (res, storedPath, filename, inline = false) => {
  if (isS3Key(storedPath)) {
    const object = await getS3Object(storedPath);
    res.setHeader("Content-Type", object.ContentType || "application/octet-stream");
    res.setHeader("Content-Disposition", `${inline ? "inline" : "attachment"}; filename="${safeDownloadName(filename)}"`);
    if (object.ContentLength != null) res.setHeader("Content-Length", String(object.ContentLength));
    if (typeof object.Body?.pipe === "function") return object.Body.pipe(res);
    return res.send(Buffer.from(await object.Body.transformToByteArray()));
  }
  const absolutePath = path.resolve(uploadsRoot, storedPath);
  if (!absolutePath.startsWith(`${uploadsRoot}${path.sep}`)) throw Object.assign(new Error("Ruta de archivo no válida"), { status: 400 });
  if (fs.existsSync(absolutePath)) return inline ? res.sendFile(absolutePath) : res.download(absolutePath, safeDownloadName(filename));
  return res.redirect(302, legacyDocumentUrl(storedPath));
};
const legalUpload = multer({
  dest: temporaryUploads,
  limits: { fileSize: 20 * 1024 * 1024, files: 11 },
  fileFilter: (req, file, callback) => callback(null, ["application/pdf", "image/png", "image/jpeg"].includes(file.mimetype)),
});
const LEGAL_FIELDS = Object.freeze({
  rfc: "rfc", curp: "curp", ife: "ife", licencia_suelo: "licencia_suelo",
  escritura_publica: "escritura_publica", acta_constitutiva: "acta_constitutiva",
  rfc_legal: "rfc_legal", domicilio: "domicilio", protocolo_higiene: "protocolo_higiene",
  credencial_guia: "credencial_guia", carta_protesta: "carta_protesta",
});
const requiredLegalFields = (giro, tipoPersona) => {
  if (Number(giro) === 3) return ["rfc", "ife", "curp", "credencial_guia", "domicilio"];
  const fields = ["rfc", "ife", "escritura_publica", "curp", "licencia_suelo", "domicilio"];
  if (Number(tipoPersona) === 2) fields.push("rfc_legal", "acta_constitutiva");
  if (Number(giro) === 17) fields.push("protocolo_higiene", "carta_protesta");
  return fields;
};
const GRAPHIC_FIELDS = Object.freeze({
  imagen_promocional: "imagen_promocional", logo: "logo", imagen1: "imagen1",
  imagen2: "imagen2", imagen3: "imagen3",
});
const graphicUpload = multer({
  dest: temporaryUploads,
  limits: { fileSize: 20 * 1024 * 1024, files: 5 },
  fileFilter: (req, file, callback) => callback(null, ["image/png", "image/jpeg"].includes(file.mimetype)),
});
const getImageDimensions = (buffer, mimeType) => {
  if (mimeType === "image/png" && buffer.length >= 24 && buffer.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) {
    return { width: buffer.readUInt32BE(16), height: buffer.readUInt32BE(20) };
  }
  if (mimeType === "image/jpeg" && buffer.length > 4 && buffer[0] === 0xff && buffer[1] === 0xd8) {
    const startOfFrame = new Set([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf]);
    let offset = 2;
    while (offset + 8 < buffer.length) {
      if (buffer[offset] !== 0xff) { offset += 1; continue; }
      const marker = buffer[offset + 1];
      if (startOfFrame.has(marker)) return { height: buffer.readUInt16BE(offset + 5), width: buffer.readUInt16BE(offset + 7) };
      if (marker === 0xd8 || marker === 0xd9) { offset += 2; continue; }
      const segmentLength = buffer.readUInt16BE(offset + 2);
      if (segmentLength < 2) break;
      offset += 2 + segmentLength;
    }
  }
  return null;
};

app.use(helmet());
app.use(cors());
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(morgan("dev"));

const CSRF_COOKIE = "ret_csrf";
const csrfCookieOptions = () => ({
  httpOnly: false,
  secure: process.env.NODE_ENV === "production",
  sameSite: "strict",
  path: "/",
  maxAge: 8 * 60 * 60 * 1000,
});
const validCsrfToken = (value) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);

app.get("/api/auth/csrf", (req, res) => {
  const currentToken = req.cookies[CSRF_COOKIE];
  const token = validCsrfToken(currentToken) ? currentToken : crypto.randomBytes(32).toString("hex");
  res.cookie(CSRF_COOKIE, token, csrfCookieOptions());
  res.set("Cache-Control", "no-store");
  res.status(200).json({ success: true, data: { csrfToken: token } });
});

app.use("/api", (req, res, next) => {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  const cookieToken = req.cookies[CSRF_COOKIE];
  const headerToken = req.get("x-csrf-token");
  if (!validCsrfToken(cookieToken) || !validCsrfToken(headerToken)) {
    return res.status(403).json({ success: false, message: "La validación de seguridad expiró. Recarga la página e intenta nuevamente" });
  }
  const cookieBuffer = Buffer.from(cookieToken, "hex");
  const headerBuffer = Buffer.from(headerToken, "hex");
  if (cookieBuffer.length !== headerBuffer.length || !crypto.timingSafeEqual(cookieBuffer, headerBuffer)) {
    return res.status(403).json({ success: false, message: "La validación de seguridad no es válida" });
  }
  next();
});

app.get("/api/health", (req, res) => {
  res.status(200).json({
    success: true,
    message: "API del RET funcionando correctamente",
  });
});

const SESSION_COOKIE = "ret_session";
const ADMIN_SESSION_COOKIE = "ret_admin_session";
const USER_SESSION_MAX_AGE = 8 * 60 * 60 * 1000;
const USER_REMEMBERED_MAX_AGE = 30 * 24 * 60 * 60 * 1000;
const ADMIN_SESSION_MAX_AGE = 4 * 60 * 60 * 1000;
const ADMIN_REMEMBERED_MAX_AGE = 7 * 24 * 60 * 60 * 1000;
const getJwtSecret = () => {
  const secret = process.env.JWT_SECRET;
  return typeof secret === "string" && secret.length >= 32 ? secret : null;
};

const requireAuth = async (req, res, next) => {
  const secret = getJwtSecret();
  if (!secret) {
    return res.status(503).json({ success: false, message: "La autenticación no está configurada" });
  }
  const token = req.cookies[SESSION_COOKIE];
  if (!token) return res.status(401).json({ success: false, message: "Sesión requerida" });
  try {
    req.auth = jwt.verify(token, secret, { algorithms: ["HS256"], issuer: "ret-api", audience: "ret-web" });
  } catch {
    res.clearCookie(SESSION_COOKIE, { path: "/" });
    return res.status(401).json({ success: false, message: "La sesión expiró o no es válida" });
  }
  try {
    const [[account]] = await pool.execute(
      "SELECT id_usr FROM ret_usr WHERE id_usr = ? AND id = ? AND activo = 1 LIMIT 1",
      [req.auth.sub, req.auth.clave],
    );
    if (!account) {
      res.clearCookie(SESSION_COOKIE, { path: "/" });
      return res.status(401).json({ success: false, message: "La sesión ya no es válida" });
    }
    next();
  } catch (error) { next(error); }
};

const requireEditableUser = async (req, res, next) => {
  try {
    const [[record]] = await pool.execute(
      `SELECT u.id_usr, COALESCE(u.edicion, 0) AS edicion, COALESCE(d.aprobado, 0) AS aprobado
       FROM ret_usr u
       JOIN ret_datos_generales d ON d.clave = u.id
       WHERE u.id_usr = ? AND u.id = ? AND u.activo = 1
       LIMIT 1`,
      [req.auth.sub, req.auth.clave],
    );
    if (!record) return res.status(401).json({ success: false, message: "La sesión ya no es válida" });
    if (Number(record.aprobado) === 1 && Number(record.edicion) !== 1) {
      return res.status(403).json({ success: false, message: "La edición de este registro requiere autorización administrativa" });
    }
    if (Number(record.aprobado) === 1 && Number(record.edicion) === 1) {
      await pool.execute(
        "UPDATE ret_datos_generales SET aprobado = 0, concluido = 0, renovar = 0 WHERE clave = ? AND aprobado = 1",
        [req.auth.clave],
      );
    }
    req.editPermission = { enabled: Number(record.edicion) === 1, approved: Number(record.aprobado) === 1 };
    next();
  } catch (error) { next(error); }
};

const requireAdmin = (req, res, next) => {
  const secret = getJwtSecret();
  if (!secret) return res.status(503).json({ success: false, message: "La autenticación no está configurada" });
  const token = req.cookies[ADMIN_SESSION_COOKIE];
  if (!token) return res.status(401).json({ success: false, message: "Sesión administrativa requerida" });
  try {
    const payload = jwt.verify(token, secret, { algorithms: ["HS256"], issuer: "ret-api", audience: "ret-admin" });
    if (payload.role !== "admin") throw new Error("Invalid admin role");
    req.admin = payload;
    next();
  } catch {
    res.clearCookie(ADMIN_SESSION_COOKIE, { path: "/" });
    return res.status(401).json({ success: false, message: "La sesión administrativa expiró o no es válida" });
  }
};

const adminSessionRequiredUrl = () => {
  const configuredUrl = String(process.env.PUBLIC_WEB_URL || "").trim();
  try {
    const target = new URL(configuredUrl || "http://localhost/");
    target.pathname = target.pathname.replace(/\/$/, "") || "/";
    target.search = "";
    target.searchParams.set("motivo", "sesion-administrativa-requerida");
    target.hash = "";
    return configuredUrl ? target.toString() : `${target.pathname}${target.search}`;
  } catch {
    return "/?motivo=sesion-administrativa-requerida";
  }
};

const rejectAdminDocumentRequest = (req, res, message) => {
  const directNavigation = req.get("Sec-Fetch-Mode") === "navigate" || String(req.get("Accept") || "").includes("text/html");
  if (directNavigation) return res.redirect(302, adminSessionRequiredUrl());
  return res.status(401).json({ success: false, message });
};

const requireAdminDocument = (req, res, next) => {
  const secret = getJwtSecret();
  if (!secret) return res.status(503).json({ success: false, message: "La autenticación no está configurada" });
  const token = req.cookies[ADMIN_SESSION_COOKIE];
  if (!token) return rejectAdminDocumentRequest(req, res, "Sesión administrativa requerida");
  try {
    const payload = jwt.verify(token, secret, { algorithms: ["HS256"], issuer: "ret-api", audience: "ret-admin" });
    if (payload.role !== "admin") throw new Error("Invalid admin role");
    req.admin = payload;
    next();
  } catch {
    res.clearCookie(ADMIN_SESSION_COOKIE, { path: "/" });
    return rejectAdminDocumentRequest(req, res, "La sesión administrativa expiró o no es válida");
  }
};

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  skipSuccessfulRequests: true,
  message: { success: false, message: "Demasiados intentos. Intenta nuevamente en 15 minutos" },
});

const adminLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  skipSuccessfulRequests: true,
  message: { success: false, message: "Demasiados intentos administrativos. Intenta nuevamente en 15 minutos" },
});

const recoveryLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 3,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { success: false, message: "Demasiadas solicitudes de recuperación. Intenta nuevamente más tarde" },
});

const registrationLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { success: false, message: "Demasiados intentos de registro. Intenta nuevamente más tarde" },
});

const publicMapLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 120,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { success: false, message: "Demasiadas consultas. Intenta nuevamente en un momento" },
});

app.post("/api/auth/login", loginLimiter, async (req, res, next) => {
  const secret = getJwtSecret();
  if (!secret) {
    return res.status(503).json({ success: false, message: "La autenticación no está configurada" });
  }
  const clave = String(req.body.clave || "").trim().toUpperCase();
  const password = String(req.body.password || "");
  const remember = req.body.remember === true || req.body.remember === 1 || req.body.remember === "1";
  const recaptchaToken = String(req.body.recaptcha_token || "").trim();
  const failedAttempts = Number(req.rateLimit?.used || 0);
  const captchaRequired = failedAttempts > 3;
  const authenticationFailure = () => res.status(401).json({
    success: false,
    message: "Clave RET o contraseña incorrecta",
    captcha_required: failedAttempts >= 3,
  });
  if (captchaRequired && !recaptchaToken) {
    return res.status(428).json({ success: false, message: "Se requiere la validación reCAPTCHA para continuar", captcha_required: true });
  }
  if (!/^RET\d{6,14}$/.test(clave) || !password || password.length > 128) {
    return authenticationFailure();
  }

  try {
    if (captchaRequired) {
      let assessment;
      try {
        assessment = await assessLogin({ token: recaptchaToken, ipAddress: req.ip, userAgent: req.get("user-agent") });
      } catch (error) {
        console.error("No fue posible consultar reCAPTCHA Enterprise:", error.code || error.message);
        return res.status(503).json({ success: false, message: "La validación de seguridad no está disponible. Intenta nuevamente más tarde", captcha_required: true });
      }
      if (!assessment.valid) {
        return res.status(403).json({ success: false, message: "No fue posible validar que seas una persona. Intenta nuevamente", captcha_required: true });
      }
    }
    const [[user]] = await pool.execute(
      `SELECT u.id_usr, u.id, u.pass, u.email, u.id_perfil, u.activo, COALESCE(u.edicion, 0) AS edicion,
              d.nombre_comercial, d.giro, d.porcentaje_registro, COALESCE(d.visible, 0) AS visible, ${renewalCondition("d")} AS en_renovacion, COALESCE(d.aprobado, 0) AS aprobado
       FROM ret_usr u
       LEFT JOIN ret_datos_generales d ON d.clave = u.id
       WHERE u.id = ? LIMIT 1`,
      [clave],
    );
    if (!user || Number(user.activo) !== 1) {
      return authenticationFailure();
    }

    let passwordMatches = false;
    const usesBcrypt = /^\$2[aby]\$/.test(user.pass || "");
    if (usesBcrypt) passwordMatches = await bcrypt.compare(password, user.pass);
    else if (/^[a-f0-9]{32}$/i.test(user.pass || "")) {
      const legacyHash = crypto.createHash("md5").update(password).digest("hex");
      passwordMatches = crypto.timingSafeEqual(Buffer.from(legacyHash), Buffer.from(user.pass.toLowerCase()));
    }
    if (!passwordMatches) {
      return authenticationFailure();
    }

    if (!usesBcrypt) {
      const upgradedHash = await bcrypt.hash(password, 12);
      await pool.execute("UPDATE ret_usr SET pass = ? WHERE id_usr = ?", [upgradedHash, user.id_usr]);
    }

    const maxAge = remember ? USER_REMEMBERED_MAX_AGE : USER_SESSION_MAX_AGE;
    const token = jwt.sign(
      { sub: String(user.id_usr), clave: user.id, perfil: user.id_perfil, remembered: remember },
      secret,
      { algorithm: "HS256", expiresIn: Math.floor(maxAge / 1000), issuer: "ret-api", audience: "ret-web", jwtid: crypto.randomUUID() },
    );
    res.cookie(SESSION_COOKIE, token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
      path: "/",
      maxAge,
    });
    res.status(200).json({ success: true, data: {
      clave: user.id, email: user.email, nombre_comercial: user.nombre_comercial,
      giro: user.giro, porcentaje_registro: user.porcentaje_registro,
      edicion: Number(user.edicion), aprobado: Number(user.aprobado), visible: Number(user.visible), en_renovacion: Number(user.en_renovacion),
      puede_editar: Number(user.aprobado) !== 1 || Number(user.edicion) === 1,
      session_expires_at: Date.now() + maxAge,
    } });
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/login", adminLoginLimiter, async (req, res, next) => {
  const secret = getJwtSecret();
  if (!secret) return res.status(503).json({ success: false, message: "La autenticación no está configurada" });
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const remember = req.body.remember === true || req.body.remember === 1 || req.body.remember === "1";
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 255 || !password || password.length > 128) {
    return res.status(401).json({ success: false, message: "Correo o contraseña incorrectos" });
  }
  try {
    const [[admin]] = await pool.execute(
      "SELECT user_id, email, password, name, role, status FROM `user` WHERE LOWER(email) = ? LIMIT 1",
      [email],
    );
    if (!admin || admin.role !== "admin" || Number(admin.status) !== 1) {
      return res.status(401).json({ success: false, message: "Correo o contraseña incorrectos" });
    }
    const usesBcrypt = /^\$2[aby]\$/.test(admin.password || "");
    let passwordMatches = false;
    if (usesBcrypt) passwordMatches = await bcrypt.compare(password, admin.password);
    else if (/^[a-f0-9]{32}$/i.test(admin.password || "")) {
      const legacyHash = crypto.createHash("md5").update(password).digest("hex");
      passwordMatches = crypto.timingSafeEqual(Buffer.from(legacyHash), Buffer.from(admin.password.toLowerCase()));
    }
    if (!passwordMatches) return res.status(401).json({ success: false, message: "Correo o contraseña incorrectos" });
    if (!usesBcrypt) {
      const upgradedHash = await bcrypt.hash(password, 12);
      await pool.execute("UPDATE `user` SET password = ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?", [upgradedHash, admin.user_id]);
    }
    const maxAge = remember ? ADMIN_REMEMBERED_MAX_AGE : ADMIN_SESSION_MAX_AGE;
    const token = jwt.sign(
      { sub: String(admin.user_id), role: "admin", email: admin.email, name: admin.name || "Administrador", remembered: remember },
      secret,
      { algorithm: "HS256", expiresIn: Math.floor(maxAge / 1000), issuer: "ret-api", audience: "ret-admin", jwtid: crypto.randomUUID() },
    );
    res.cookie(ADMIN_SESSION_COOKIE, token, { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "strict", path: "/", maxAge });
    res.status(200).json({ success: true, data: { email: admin.email, name: admin.name || "Administrador", role: "admin", session_expires_at: Date.now() + maxAge } });
  } catch (error) { next(error); }
});

app.get("/api/admin/me", requireAdmin, async (req, res, next) => {
  try {
    const [[admin]] = await pool.execute("SELECT email, name, role, status FROM `user` WHERE user_id = ? LIMIT 1", [req.admin.sub]);
    if (!admin || admin.role !== "admin" || Number(admin.status) !== 1) return res.status(401).json({ success: false, message: "La cuenta administrativa no está activa" });
    res.status(200).json({ success: true, data: { email: admin.email, name: admin.name || "Administrador", role: admin.role, session_expires_at: Number(req.admin.exp) * 1000 } });
  } catch (error) { next(error); }
});

app.post("/api/admin/logout", requireAdmin, (req, res) => {
  res.clearCookie(ADMIN_SESSION_COOKIE, { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "strict", path: "/" });
  res.status(200).json({ success: true });
});

const getCedulaRecord = async (executor, clave, lock = false) => {
  const [rows] = await executor.execute(
    `SELECT d.clave, d.nombre_comercial, d.info_rfc, d.rfc_empresa, d.correo,
      d.calle, d.numero, d.interior, d.colonia, d.cp, d.fecha_registro,
      d.visible, ${renewalCondition("d")} AS en_renovacion, d.concluido, d.aprobado, d.renovar, d.cadena_aprobacion, a.cedula_ret,
      (COALESCE(u.fecha_renovacion, d.fecha_registro) IS NOT NULL
       AND DATEDIFF(CURRENT_DATE(), DATE(COALESCE(u.fecha_renovacion, d.fecha_registro))) > 1095
       AND COALESCE(d.renovar, 0) = 0) AS es_vencido,
      g.giro, m.municipio, u.email AS cuenta_email, u.fecha_renovacion
     FROM ret_datos_generales d
     LEFT JOIN ret_giro g ON g.id_giro = d.giro
     LEFT JOIN ret_municipio m ON m.id_municipio = d.municipio
     LEFT JOIN ret_archivo_legal a ON a.clave = d.clave
     LEFT JOIN (SELECT id, MAX(email) AS email, MAX(fecha_renovacion) AS fecha_renovacion
       FROM ret_usr WHERE activo = 1 GROUP BY id) u ON u.id = d.clave
     WHERE d.clave = ? LIMIT 1${lock ? " FOR UPDATE" : ""}`,
    [clave],
  );
  if (!rows[0]) return null;
  const [viewRows] = await executor.execute(
    `SELECT dg_fecha_registro_alt, dg_fecha_registro
     FROM vw_usr_datos
     WHERE clave = ?
     LIMIT 1`,
    [clave],
  );
  const row = rows[0];
  const certificateDate = row.fecha_renovacion || viewRows[0]?.dg_fecha_registro || null;
  return {
    ...row,
    fecha_inscripcion: row.fecha_renovacion || viewRows[0]?.dg_fecha_registro_alt || "",
    fecha_vigencia_base: certificateDate,
    correo: row.correo || row.cuenta_email || "",
    rfc: row.info_rfc || row.rfc_empresa || "",
    domicilio: [row.calle, row.numero, row.interior ? `Int. ${row.interior}` : "", row.colonia, row.cp ? `C.P. ${row.cp}` : ""].filter(Boolean).join(", "),
  };
};

const publicVerificationUrl = (clave, seal) => {
  const configuredBase = String(process.env.PUBLIC_WEB_URL || "").trim();
  if (!configuredBase) {
    if (process.env.NODE_ENV === "production") throw new Error("PUBLIC_WEB_URL es obligatoria para generar el QR de la Cédula RET");
    return `http://localhost:5173/verificar/${encodeURIComponent(clave)}/${encodeURIComponent(seal)}`;
  }
  const base = new URL(configuredBase);
  if (process.env.NODE_ENV === "production" && base.protocol !== "https:") throw new Error("PUBLIC_WEB_URL debe usar HTTPS en producción");
  base.pathname = `${base.pathname.replace(/\/$/, "")}/verificar/${encodeURIComponent(clave)}/${encodeURIComponent(seal)}`;
  base.search = "";
  base.hash = "";
  return base.toString();
};

app.post("/api/admin/tramites/:clave/aprobar", requireAdmin, async (req, res, next) => {
  const clave = String(req.params.clave || "").trim().toUpperCase();
  if (!/^RET[A-Z0-9-]{4,40}$/.test(clave)) return res.status(400).json({ success: false, message: "La clave RET no es válida" });
  let connection;
  let uploadedCedulaKey = "";
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const record = await getCedulaRecord(connection, clave, true);
    if (!record) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el registro" });
    }
    if (Number(record.concluido) !== 1) {
      await connection.rollback();
      return res.status(409).json({ success: false, message: "El usuario debe concluir sus formularios antes de aprobar el registro" });
    }
    if (Number(record.aprobado) === 1) {
      await connection.rollback();
      return res.status(409).json({ success: false, message: "El registro ya se encuentra aprobado" });
    }
    const approvedAt = new Date();
    const isRenewalApproval = Boolean(record.fecha_renovacion);
    const approvalSeal = createApprovalSeal({ clave, approvedAt: approvedAt.toISOString() });
    const pdf = await generateCedulaRet({
      ...record,
      fecha_inscripcion: isRenewalApproval ? approvedAt : record.fecha_inscripcion,
      fecha_vigencia_base: isRenewalApproval ? approvedAt : record.fecha_vigencia_base,
      cadena_aprobacion: approvalSeal,
      fecha_aprobacion: approvedAt,
      verificationUrl: publicVerificationUrl(clave, approvalSeal),
    });
    uploadedCedulaKey = `${S3_PREFIX}/${clave}/cedulas/Cedula-RET-${clave}-${approvedAt.getTime()}.pdf`;
    await putS3Object({ key: uploadedCedulaKey, body: pdf, contentType: "application/pdf", filename: `Cedula-RET-${clave}.pdf` });
    await connection.execute(
      `UPDATE ret_datos_generales SET concluido = 1, aprobado = 1, renovar = 0, cadena_aprobacion = ? WHERE clave = ?`,
      [approvalSeal, clave],
    );
    if (isRenewalApproval) await connection.execute("UPDATE ret_usr SET fecha_renovacion = ?, edicion = 0 WHERE id = ?", [approvedAt, clave]);
    else await connection.execute("UPDATE ret_usr SET edicion = 0 WHERE id = ?", [clave]);
    await connection.execute("UPDATE ret_archivo_legal SET cedula_ret = ? WHERE clave = ?", [uploadedCedulaKey, clave]);
    await connection.commit();
    let emailSent = false;
    let emailMessage = "";
    if (record.correo) {
      try {
        await sendApprovalCertificate({ to: record.correo, clave, nombreComercial: record.nombre_comercial, pdf });
        emailSent = true;
      } catch (mailError) {
        emailMessage = "El registro fue aprobado, pero no fue posible enviar el correo";
        console.error("No fue posible enviar la Cédula RET:", mailError.code || mailError.message);
      }
    } else emailMessage = "El registro fue aprobado, pero no tiene un correo asociado";
    res.status(200).json({ success: true, message: emailSent ? "Registro aprobado y Cédula RET enviada por correo" : emailMessage, data: { clave, emailSent } });
  } catch (error) {
    if (connection) await connection.rollback().catch(() => {});
    if (uploadedCedulaKey) await deleteS3Object(uploadedCedulaKey).catch(() => {});
    next(error);
  } finally {
    if (connection) connection.release();
  }
});

const serveCedula = (userAccess) => async (req, res, next) => {
  try {
    const clave = userAccess ? req.auth.clave : String(req.params.clave || "").trim().toUpperCase();
    if (userAccess) {
      const [[account]] = await pool.execute(
        "SELECT id_usr FROM ret_usr WHERE id_usr = ? AND id = ? AND activo = 1 LIMIT 1",
        [req.auth.sub, clave],
      );
      if (!account) return res.status(401).json({ success: false, message: "Sesión no válida" });
    }
    const record = await getCedulaRecord(pool, clave);
    if (!record || Number(record.aprobado) !== 1 || !record.cadena_aprobacion || (userAccess && (Number(record.visible) !== 1 || Number(record.en_renovacion) === 1))) {
      return res.status(404).json({ success: false, message: "La Cédula RET no está disponible" });
    }
    const approvedAt = new Date(Number(String(record.cadena_aprobacion).split(".")[0]));
    const pdf = await generateCedulaRet({
      ...record,
      fecha_aprobacion: approvedAt,
      verificationUrl: publicVerificationUrl(clave, record.cadena_aprobacion),
    });
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `inline; filename="Cedula-RET-${clave}.pdf"`);
    res.setHeader("Cache-Control", "private, no-store");
    res.send(pdf);
  } catch (error) { next(error); }
};

app.get("/api/admin/tramites/:clave/cedula", requireAdmin, serveCedula(false));
app.get("/api/registro/cedula", requireAuth, serveCedula(true));

const ADMIN_DOCUMENT_FIELDS = Object.freeze({
  rfc: "Constancia de Situación Fiscal / RFC",
  curp: "CURP",
  ife: "Identificación Oficial con Fotografía / INE",
  licencia_suelo: "Licencia de Uso de Suelo",
  escritura_publica: "Escritura Pública / Contrato de Arrendamiento",
  acta_constitutiva: "Acta Constitutiva y carta poder",
  rfc_legal: "RFC del representante legal",
  domicilio: "Comprobante de Domicilio",
  protocolo_higiene: "Protocolo de Higiene",
  credencial_guia: "Credencial de guía vigente",
  carta_protesta: "Carta protesta",
  imagen_promocional: "Imagen Promocional",
  logo: "Logotipo",
  imagen1: "Fotografía exterior",
  imagen2: "Fotografía interior",
  imagen3: "Imagen de las instalaciones",
});

app.get("/api/admin/tramites/:clave/expediente", requireAdmin, async (req, res, next) => {
  try {
    const clave = String(req.params.clave || "").trim().toUpperCase();
    const [[general]] = await pool.execute(
      `SELECT d.*, g.giro AS giro_nombre, m.municipio AS municipio_nombre,
        ${statusCase("d")} AS estatus
       FROM ret_datos_generales d
       LEFT JOIN ret_giro g ON g.id_giro = d.giro
       LEFT JOIN ret_municipio m ON m.id_municipio = d.municipio
       WHERE d.clave = ? LIMIT 1`,
      [clave],
    );
    if (!general) return res.status(404).json({ success: false, message: "No se encontró el expediente" });
    const giroTable = GIRO_TABLES[Number(general.giro)];
    const [technicalResult, giroResult, filesResult] = await Promise.all([
      pool.execute("SELECT * FROM ret_frm_tecnicos WHERE clave = ? LIMIT 1", [clave]),
      giroTable ? pool.query("SELECT * FROM ?? WHERE clave = ? LIMIT 1", [giroTable, clave]) : Promise.resolve([[]]),
      pool.execute(`SELECT ${Object.keys(ADMIN_DOCUMENT_FIELDS).map((field) => `\`${field}\``).join(", ")} FROM ret_archivo_legal WHERE clave = ? LIMIT 1`, [clave]),
    ]);
    const technical = technicalResult[0][0] || {};
    const giroData = giroResult[0][0] || {};
    const files = filesResult[0][0] || {};
    const documents = Object.entries(ADMIN_DOCUMENT_FIELDS).map(([field, label]) => ({ field, label, available: Boolean(files?.[field]) }));
    res.status(200).json({ success: true, data: {
      general,
      technical: technical || {},
      giro: giroData,
      giroTable: giroTable || null,
      documents,
    } });
  } catch (error) { next(error); }
});

app.get("/api/admin/tramites/:clave/documentos/:field", requireAdminDocument, async (req, res, next) => {
  const field = String(req.params.field || "");
  if (!ADMIN_DOCUMENT_FIELDS[field]) return res.status(404).json({ success: false, message: "Documento no válido" });
  try {
    const [[row]] = await pool.query("SELECT ?? AS file_path FROM ret_archivo_legal WHERE clave = ? LIMIT 1", [field, req.params.clave]);
    if (!row?.file_path) return res.status(404).json({ success: false, message: "Archivo no encontrado" });
    await sendStoredObject(res, row.file_path, `${field}-${req.params.clave}${path.extname(row.file_path) || ""}`, true);
  } catch (error) { next(error); }
});

app.post("/api/admin/tramites/:clave/validar-documentos-recuperados", requireAdmin, async (req, res, next) => {
  const clave = String(req.params.clave || "").trim().toUpperCase();
  if (!/^RET[A-Z0-9-]{4,40}$/.test(clave)) return res.status(400).json({ success: false, message: "La clave RET no es válida" });
  try {
    const [result] = await pool.execute(
      "UPDATE ret_datos_generales SET s3 = 0 WHERE clave = ? AND s3 = 1",
      [clave],
    );
    if (!result.affectedRows) {
      const [[record]] = await pool.execute("SELECT clave FROM ret_datos_generales WHERE clave = ? LIMIT 1", [clave]);
      if (!record) return res.status(404).json({ success: false, message: "No se encontró el expediente" });
      return res.status(409).json({ success: false, message: "Este expediente ya no está marcado para recuperación documental" });
    }
    res.status(200).json({ success: true, message: "Los documentos recuperados fueron validados correctamente" });
  } catch (error) { next(error); }
});

app.post("/api/admin/tramites/:clave/observaciones", requireAdmin, async (req, res, next) => {
  const clave = String(req.params.clave || "").trim().toUpperCase();
  const observations = String(req.body.observaciones || "").trim();
  if (observations.length < 10 || observations.length > 2000) return res.status(400).json({ success: false, message: "Escribe observaciones claras de entre 10 y 2000 caracteres" });
  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const record = await getCedulaRecord(connection, clave, true);
    if (!record) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el registro" });
    }
    const expired = Number(record.es_vencido) === 1;
    if (Number(record.visible) !== 1 || (!expired && Number(record.aprobado) === 1)) {
      await connection.rollback();
      return res.status(409).json({ success: false, message: "Solo se pueden observar trámites pendientes, concluidos para validar o vencidos" });
    }
    await connection.execute(
      `UPDATE ret_datos_generales SET concluido = 0, aprobado = 0, renovar = 0,
       observaciones = ?, notifica_observacion = 1 WHERE clave = ?`,
      [observations, clave],
    );
    await connection.commit();
    let emailSent = false;
    if (record.correo) {
      try {
        await sendReviewObservations({ to: record.correo, clave, nombreComercial: record.nombre_comercial, observations });
        emailSent = true;
      } catch (mailError) {
        console.error("No fue posible enviar las observaciones RET:", mailError.code || mailError.message);
      }
    }
    const successMessage = expired ? "Observaciones enviadas al titular del trámite vencido" : "Observaciones enviadas; el trámite regresó a Pendientes";
    const mailFailureMessage = expired ? "Las observaciones se registraron, pero no fue posible enviar el correo" : "El trámite regresó a Pendientes, pero no fue posible enviar el correo";
    res.status(200).json({ success: true, message: emailSent ? successMessage : mailFailureMessage, data: { emailSent } });
  } catch (error) {
    if (connection) await connection.rollback().catch(() => {});
    next(error);
  } finally {
    if (connection) connection.release();
  }
});

app.delete("/api/admin/tramites/:clave", requireAdmin, async (req, res, next) => {
  const clave = String(req.params.clave || "").trim().toUpperCase();
  if (!/^RET[A-Z0-9-]{4,40}$/.test(clave)) {
    return res.status(400).json({ success: false, message: "La clave RET no es válida" });
  }
  try {
    const [result] = await pool.execute(
      `UPDATE ret_datos_generales d LEFT JOIN ret_usr u ON u.id = d.clave
       SET d.visible = 0, u.activo = 0, u.edicion = 0
       WHERE d.clave = ? AND d.visible = 1`,
      [clave],
    );
    if (!result.affectedRows) return res.status(404).json({ success: false, message: "No se encontró un registro visible con esa clave" });
    return res.json({ success: true, message: "El registro se dio de baja" });
  } catch (error) { next(error); }
});

app.post("/api/admin/tramites/:clave/vencido", requireAdmin, async (req, res, next) => {
  const clave = String(req.params.clave || "").trim().toUpperCase();
  if (!/^RET[A-Z0-9-]{4,40}$/.test(clave)) return res.status(400).json({ success: false, message: "La clave RET no es válida" });
  try {
    const [result] = await pool.execute(
      `UPDATE ret_datos_generales AS d
       SET visible = 0, concluido = 0, aprobado = 0
       WHERE d.clave = ? AND d.visible = 1 AND ${validityBaseDate("d")} IS NOT NULL
         AND DATEDIFF(CURRENT_DATE(), DATE(${validityBaseDate("d")})) > 1095
         AND COALESCE(d.renovar, 0) = 0`,
      [clave],
    );
    if (!result.affectedRows) return res.status(409).json({ success: false, message: "El trámite no cumple las condiciones para enviarse a Vencidos" });
    res.status(200).json({ success: true, message: "El trámite fue enviado a Vencidos correctamente" });
  } catch (error) { next(error); }
});

app.get("/api/cedulas/verificar/:clave/:cadena", publicMapLimiter, async (req, res, next) => {
  try {
    const clave = String(req.params.clave || "").trim().toUpperCase();
    const cadena = String(req.params.cadena || "").trim();
    if (!/^RET[A-Z0-9-]{4,40}$/.test(clave) || !validApprovalToken(cadena)) {
      return res.status(400).json({ success: false, message: "Los datos de verificación no son válidos" });
    }
    const [[record]] = await pool.execute(
      `SELECT v.clave, v.nombre_comercial, v.calle, v.numero, v.interior, v.colonia, v.cp,
        v.municipio_nombre AS municipio, v.g_giro AS giro,
        DATE_FORMAT(COALESCE((SELECT MAX(u.fecha_renovacion) FROM ret_usr u WHERE u.id = v.clave), v.dg_fecha_registro), '%d/%m/%Y') AS fecha_inscripcion,
        DATE_FORMAT(DATE_ADD(COALESCE((SELECT MAX(u.fecha_renovacion) FROM ret_usr u WHERE u.id = v.clave), v.dg_fecha_registro), INTERVAL 3 YEAR), '%d/%m/%Y') AS vigencia
       FROM vw_usr_datos v
       WHERE v.clave = ? AND v.cadena_aprobacion = ? AND v.aprobado = 1 AND v.visible = 1
       LIMIT 1`,
      [clave, cadena],
    );
    res.set("Cache-Control", "no-store");
    res.set("X-Robots-Tag", "noindex, nofollow");
    if (!record) return res.status(404).json({ success: false, message: "La Cédula RET no fue encontrada o ya no es válida" });
    const domicilio = [
      record.calle,
      record.numero,
      record.interior ? `Int. ${record.interior}` : "",
      record.colonia,
      record.cp ? `C.P. ${record.cp}` : "",
      record.municipio,
    ].filter(Boolean).join(", ");
    res.status(200).json({
      success: true,
      message: "Cédula RET válida",
      data: {
        clave: record.clave,
        nombre_comercial: record.nombre_comercial || "",
        domicilio,
        giro: decodeLegacyHtmlEntities(record.giro || ""),
        fecha_inscripcion: record.fecha_inscripcion || "",
        vigencia: record.vigencia || "",
      },
    });
  } catch (error) { next(error); }
});

app.get("/api/cedulas/verificar/:cadena", publicMapLimiter, async (req, res, next) => {
  try {
    const cadena = String(req.params.cadena || "").trim();
    if (!validApprovalToken(cadena)) return res.status(400).json({ success: false, message: "Sello digital no válido" });
    const [[record]] = await pool.execute(
      `SELECT d.clave, d.nombre_comercial, g.giro, m.municipio
       FROM ret_datos_generales d
       LEFT JOIN ret_giro g ON g.id_giro = d.giro
       LEFT JOIN ret_municipio m ON m.id_municipio = d.municipio
       WHERE d.cadena_aprobacion = ? AND d.aprobado = 1 LIMIT 1`,
      [cadena],
    );
    if (!record) return res.status(404).json({ success: false, message: "La Cédula RET no fue encontrada o ya no es válida" });
    res.status(200).json({ success: true, message: "Cédula RET válida", data: { ...record, fecha_aprobacion: new Date(Number(cadena.split(".")[0])).toISOString() } });
  } catch (error) { next(error); }
});

app.get("/api/admin/dashboard", requireAdmin, async (req, res, next) => {
  try {
    const [[metricsRows], [byGiro], [byMunicipio], [activityRows]] = await Promise.all([
      pool.query(`SELECT
        SUM(d.visible = 1) AS total_registros,
        SUM(d.visible = 1 AND DATE(d.fecha_registro) = CURRENT_DATE()) AS hoy,
        SUM(d.visible = 1 AND ${currentPendingCondition("d")}) AS pendientes,
        SUM(d.visible = 1 AND ${concludedCondition("d")}) AS concluidos,
        SUM(d.visible = 1 AND COALESCE(d.aprobado, 0) = 1) AS aprobados,
        SUM(d.visible = 1 AND ${currentRenewalCondition("d")}) AS renovaciones
        FROM ret_datos_generales d`),
      pool.query(`SELECT COALESCE(g.giro, 'Sin especificar') AS label, COUNT(*) AS total
        FROM ret_datos_generales d LEFT JOIN ret_giro g ON g.id_giro = d.giro
        WHERE d.visible = 1 GROUP BY d.giro, g.giro ORDER BY total DESC LIMIT 6`),
      pool.query(`SELECT COALESCE(m.municipio, 'Sin especificar') AS label, COUNT(*) AS total
        FROM ret_datos_generales d LEFT JOIN ret_municipio m ON m.id_municipio = d.municipio
        WHERE d.visible = 1 GROUP BY d.municipio, m.municipio ORDER BY total DESC LIMIT 6`),
      pool.query(`SELECT DATE(fecha_registro) AS date, COUNT(*) AS total
        FROM ret_datos_generales
        WHERE fecha_registro >= CURRENT_DATE() - INTERVAL 6 DAY
        GROUP BY DATE(fecha_registro) ORDER BY date`),
    ]);
    const activityMap = new Map(activityRows.map((row) => [new Date(row.date).toISOString().slice(0, 10), Number(row.total)]));
    const activity = Array.from({ length: 7 }, (_, index) => {
      const date = new Date();
      date.setHours(12, 0, 0, 0);
      date.setDate(date.getDate() - (6 - index));
      const key = date.toISOString().slice(0, 10);
      return { date: key, total: activityMap.get(key) || 0 };
    });
    res.status(200).json({ success: true, data: { metrics: metricsRows[0] || {}, byGiro, byMunicipio, activity } });
  } catch (error) { next(error); }
});

app.get("/api/admin/tramites", requireAdmin, async (req, res, next) => {
  try {
    const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
    const pageSize = Math.min(50, Math.max(5, Number.parseInt(req.query.pageSize, 10) || 10));
    const search = String(req.query.search || "").trim().slice(0, 100);
    const status = String(req.query.status || "").trim();
    const statusClauses = {
      Pendiente: currentPendingCondition("d"),
      Concluido: concludedCondition("d"),
      Aprobado: "COALESCE(d.aprobado, 0) = 1",
      "Renovación": currentRenewalCondition("d"),
    };
    const filters = ["d.visible = 1"];
    const params = [];
    if (search) {
      filters.push("(d.clave LIKE ? OR d.nombre_comercial LIKE ? OR d.correo LIKE ? OR g.giro LIKE ? OR m.municipio LIKE ?)");
      const term = `%${search}%`;
      params.push(term, term, term, term, term);
    }
    if (statusClauses[status]) filters.push(statusClauses[status]);
    const fromSql = `FROM ret_datos_generales d
      LEFT JOIN ret_giro g ON g.id_giro = d.giro
      LEFT JOIN ret_municipio m ON m.id_municipio = d.municipio
      WHERE ${filters.join(" AND ")}`;
    const offset = (page - 1) * pageSize;
    const [[countRows], [rows]] = await Promise.all([
      pool.execute(`SELECT COUNT(*) AS total ${fromSql}`, params),
      pool.execute(`SELECT d.clave, d.nombre_comercial, d.correo, d.fecha_registro, d.s3,
        (SELECT u.id_usr FROM ret_usr u WHERE u.id = d.clave AND u.activo = 1 ORDER BY u.id_usr DESC LIMIT 1) AS id_usuario,
        COALESCE((SELECT u.edicion FROM ret_usr u WHERE u.id = d.clave AND u.activo = 1 ORDER BY u.id_usr DESC LIMIT 1), 0) AS edicion,
        g.giro, m.municipio, ${statusCase("d")} AS estatus
        ${fromSql} ORDER BY d.fecha_registro DESC, d.id_pts DESC LIMIT ${pageSize} OFFSET ${offset}`, params),
    ]);
    const total = Number(countRows[0]?.total || 0);
    res.status(200).json({ success: true, data: { rows, total, page, pageSize, pages: Math.max(1, Math.ceil(total / pageSize)) } });
  } catch (error) { next(error); }
});

app.post("/api/admin/tramites/:clave/activar-edicion", requireAdmin, async (req, res, next) => {
  const clave = String(req.params.clave || "").trim().toUpperCase();
  if (!/^RET[A-Z0-9-]{4,40}$/.test(clave)) return res.status(400).json({ success: false, message: "La clave RET no es válida" });
  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[user]] = await connection.execute(
      `SELECT u.id_usr, COALESCE(u.edicion, 0) AS edicion
       FROM ret_usr u
       JOIN ret_datos_generales d ON d.clave = u.id
       WHERE u.id = ? AND u.activo = 1
       ORDER BY u.id_usr DESC
       LIMIT 1 FOR UPDATE`,
      [clave],
    );
    if (!user) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "El trámite no tiene un usuario RET activo asociado" });
    }
    if (Number(user.edicion) === 1) {
      await connection.rollback();
      return res.status(409).json({ success: false, message: "La edición ya se encuentra habilitada para este usuario RET" });
    }
    const [result] = await connection.execute(
      `UPDATE ret_usr SET edicion = 1
       WHERE id_usr = ? AND id = ? AND activo = 1 AND COALESCE(edicion, 0) = 0`,
      [user.id_usr, clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(409).json({ success: false, message: "No fue posible activar la edición del usuario seleccionado" });
    }
    await connection.commit();
    res.status(200).json({
      success: true,
      message: "Edición habilitada correctamente. El usuario RET ya puede modificar su información.",
      data: { clave, id_usuario: user.id_usr, edicion: 1 },
    });
  } catch (error) {
    if (connection) await connection.rollback().catch(() => {});
    next(error);
  } finally { if (connection) connection.release(); }
});

app.post("/api/admin/tramites/:clave/activar-renovacion", requireAdmin, async (req, res, next) => {
  const clave = String(req.params.clave || "").trim().toUpperCase();
  if (!/^RET[A-Z0-9-]{4,40}$/.test(clave)) return res.status(400).json({ success: false, message: "La clave RET no es válida" });
  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[record]] = await connection.execute(
      `SELECT d.clave, d.nombre_comercial, d.correo, d.renovar, d.visible,
        ${renewalCondition("d")} AS es_renovacion,
        (SELECT u.email FROM ret_usr u WHERE u.id = d.clave ORDER BY u.activo DESC, u.id_usr DESC LIMIT 1) AS usuario_correo,
        (SELECT u.id_usr FROM ret_usr u WHERE u.id = d.clave ORDER BY u.activo DESC, u.id_usr DESC LIMIT 1) AS id_usuario
       FROM ret_datos_generales d WHERE d.clave = ? LIMIT 1 FOR UPDATE`,
      [clave],
    );
    if (!record) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el registro" });
    }
    if (Number(record.visible) !== 1 || Number(record.es_renovacion) !== 1) {
      await connection.rollback();
      return res.status(409).json({ success: false, message: "Solo se pueden activar registros con estatus Renovación" });
    }
    if (!record.id_usuario) {
      await connection.rollback();
      return res.status(409).json({ success: false, message: "El registro no tiene un usuario de acceso asociado" });
    }
    await connection.execute(
      `UPDATE ret_datos_generales
       SET renovar = 0, concluido = 0, aprobado = 0, visible = 1, porcentaje_registro = 10
       WHERE clave = ?`,
      [clave],
    );
    await connection.execute(
      "UPDATE ret_usr SET activo = 1, porcentaje_registro = 10, fecha_renovacion = CURRENT_TIMESTAMP WHERE id_usr = ?",
      [record.id_usuario],
    );
    await connection.commit();

    const recipient = String(record.usuario_correo || record.correo || "").trim();
    let emailSent = false;
    if (recipient) {
      try {
        await sendRenewalActivation({ to: recipient, clave, nombreComercial: record.nombre_comercial });
        emailSent = true;
      } catch (mailError) {
        console.error("No fue posible enviar la activación de renovación RET:", mailError.code || mailError.message);
      }
    }
    const message = emailSent
      ? "Renovación activada y aviso enviado por correo"
      : "La renovación fue activada, pero no fue posible enviar el correo";
    return res.status(200).json({ success: true, message, data: { clave, emailSent } });
  } catch (error) {
    if (connection) await connection.rollback().catch(() => {});
    next(error);
  } finally {
    if (connection) connection.release();
  }
});

app.get("/api/admin/usuarios", requireAdmin, async (req, res, next) => {
  try {
    const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
    const pageSize = Math.min(50, Math.max(5, Number.parseInt(req.query.pageSize, 10) || 10));
    const search = String(req.query.search || "").trim().slice(0, 100);
    const filters = ["NOT (COALESCE(u.activo, 0) = 0 AND COALESCE(d.visible, 1) = 0)"];
    const params = [];
    if (search) {
      filters.push("(u.id LIKE ? OR u.email LIKE ? OR d.nombre_comercial LIKE ?)");
      const term = `%${search}%`;
      params.push(term, term, term);
    }
    const whereSql = filters.length ? `WHERE ${filters.join(" AND ")}` : "";
    const fromSql = `FROM ret_usr u LEFT JOIN ret_datos_generales d ON d.clave = u.id ${whereSql}`;
    const offset = (page - 1) * pageSize;
    const [[countRows], [rows]] = await Promise.all([
      pool.execute(`SELECT COUNT(*) AS total ${fromSql}`, params),
      pool.execute(`SELECT u.id_usr, u.id AS clave, u.email, u.activo, u.id_perfil,
        u.fecha_registro, u.fecha_renovacion, u.porcentaje_registro, d.nombre_comercial
        ${fromSql} ORDER BY u.id_usr DESC LIMIT ${pageSize} OFFSET ${offset}`, params),
    ]);
    const total = Number(countRows[0]?.total || 0);
    res.status(200).json({ success: true, data: { rows, total, page, pageSize, pages: Math.max(1, Math.ceil(total / pageSize)) } });
  } catch (error) { next(error); }
});

app.get("/api/admin/reportes", requireAdmin, (req, res) => {
  const reports = [
    ...Object.entries(STATE_REPORTS).map(([id, report]) => ({ id, title: report.title, category: "Estado del trámite" })),
    ...Object.entries(APP_REPORTS).map(([id, report]) => ({ id, title: report.title, category: "Aplicación móvil" })),
  ];
  res.status(200).json({ success: true, data: reports });
});

app.get("/api/admin/reportes/:tipo.xlsx", requireAdmin, async (req, res, next) => {
  try {
    const type = String(req.params.tipo || "");
    const report = await queryReport(pool, type);
    if (!report) return res.status(404).json({ success: false, message: "El reporte solicitado no existe" });
    const workbook = await buildWorkbook(report);
    const filename = `RET-${type}-${new Date().toISOString().slice(0, 10)}.xlsx`;
    res.setHeader("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.setHeader("Cache-Control", "no-store");
    res.send(Buffer.from(workbook));
  } catch (error) { next(error); }
});

app.post("/api/admin/usuarios/:id/password", requireAdmin, async (req, res, next) => {
  try {
    const userId = Number.parseInt(req.params.id, 10);
    const password = String(req.body.password || "");
    if (!Number.isInteger(userId) || userId < 1) return res.status(400).json({ success: false, message: "El usuario no es válido" });
    if (password.length < 12 || password.length > 128 || !/[a-z]/.test(password) || !/[A-Z]/.test(password) || !/\d/.test(password) || !/[^A-Za-z0-9]/.test(password)) {
      return res.status(400).json({ success: false, message: "La contraseña debe tener entre 12 y 128 caracteres, mayúscula, minúscula, número y símbolo" });
    }
    const passwordHash = await bcrypt.hash(password, 12);
    const [[user]] = await pool.execute(
      `SELECT u.id AS clave, u.email, d.nombre_comercial
       FROM ret_usr u LEFT JOIN ret_datos_generales d ON d.clave = u.id
       WHERE u.id_usr = ? LIMIT 1`,
      [userId],
    );
    if (!user) return res.status(404).json({ success: false, message: "No se encontró el usuario" });
    const [result] = await pool.execute(
      `UPDATE ret_usr u LEFT JOIN ret_datos_generales d ON d.clave = u.id
       SET u.pass = ?, u.activo = 1 WHERE u.id_usr = ?
       AND NOT (COALESCE(u.activo, 0) = 0 AND COALESCE(d.visible, 1) = 0)`,
      [passwordHash, userId],
    );
    if (!result.affectedRows) return res.status(409).json({ success: false, message: "No se puede restablecer la contraseña de un registro dado de baja" });
    const email = String(user.email || "").trim();
    let correoEnviado = false;
    if (email) {
      try {
        const delivery = await sendPasswordRecovery({
          to: email,
          clave: user.clave,
          temporaryPassword: password,
          nombreComercial: user.nombre_comercial,
        });
        correoEnviado = !delivery.rejected?.length;
      } catch (mailError) {
        console.error("Falló el correo del restablecimiento administrativo:", mailError.code || "Error de envío");
      }
    }
    res.status(200).json({
      success: true,
      correo_enviado: correoEnviado,
      message: correoEnviado
        ? "Contraseña actualizada, usuario activado y correo enviado"
        : email
          ? "La contraseña se guardó y la cuenta quedó activa, pero no se pudo completar el envío del correo"
          : "La contraseña se guardó y la cuenta quedó activa, pero el usuario no tiene un correo registrado",
    });
  } catch (error) { next(error); }
});

app.post("/api/auth/recuperar-password", recoveryLimiter, async (req, res) => {
  const correo = String(req.body.email || req.body.correo || "").trim().toLowerCase();
  const clave = String(req.body.clave || "").trim().toUpperCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(correo) || correo.length > 254) {
    return res.status(400).json({ success: false, message: "Ingresa un correo electrónico válido" });
  }
  if (!/^RET\d{6,14}$/.test(clave)) {
    return res.status(400).json({ success: false, message: "Ingresa una Clave RET válida" });
  }

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[user]] = await connection.execute(
      `SELECT u.id_usr, u.id AS clave, u.email, u.activo, d.nombre_comercial, d.visible
       FROM ret_usr u LEFT JOIN ret_datos_generales d ON d.clave = u.id
       WHERE u.id = ? AND LOWER(u.email) = ? LIMIT 1 FOR UPDATE`,
      [clave, correo],
    );
    if (!user) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "La Clave RET y el correo electrónico no corresponden a la misma cuenta" });
    }
    if (Number(user.activo) === 0 && user.visible != null && Number(user.visible) === 0) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "El registro está dado de baja" });
    }
    const temporaryPassword = generatePassword();
    const passwordHash = await bcrypt.hash(temporaryPassword, 12);
    await sendPasswordRecovery({
      to: user.email,
      clave: user.clave,
      temporaryPassword,
      nombreComercial: user.nombre_comercial,
    });
    await connection.execute("UPDATE ret_usr SET pass = ?, activo = 1 WHERE id_usr = ?", [passwordHash, user.id_usr]);
    await connection.commit();
    return res.status(200).json({ success: true, message: Number(user.activo) === 1
      ? "Las nuevas credenciales fueron enviadas al correo registrado"
      : "La cuenta fue reactivada y las nuevas credenciales fueron enviadas al correo registrado" });
  } catch (error) {
    if (connection) await connection.rollback();
    console.error("No fue posible procesar la recuperación de acceso:", error.code || error.message);
    return res.status(503).json({ success: false, message: "No fue posible enviar el correo de recuperación. Intenta nuevamente más tarde" });
  } finally {
    if (connection) connection.release();
  }
});

app.put("/api/auth/password", requireAuth, recoveryLimiter, async (req, res, next) => {
  try {
    const { currentPassword, password } = req.body || {};
    if (typeof currentPassword !== "string" || !currentPassword || currentPassword.length > 128) {
      return res.status(400).json({ success: false, message: "Ingresa tu contraseña actual" });
    }
    if (typeof password !== "string" || !password) {
      return res.status(400).json({ success: false, message: "Ingresa tu nueva contraseña" });
    }
    if (Buffer.byteLength(password) > 72) {
      return res.status(400).json({ success: false, message: "La contraseña supera el máximo permitido de 72 bytes" });
    }
    if (password === currentPassword) {
      return res.status(400).json({ success: false, message: "Elige una contraseña distinta de la actual" });
    }
    const account = [req.auth.sub, req.auth.clave];
    const [[user]] = await pool.execute("SELECT pass FROM ret_usr WHERE id_usr = ? AND id = ? AND activo = 1", account);
    if (!user) return res.status(401).json({ success: false, message: "Sesión no válida" });
    const hash = String(user.pass || "");
    const matches = /^\$2[aby]\$/.test(hash)
      ? await bcrypt.compare(currentPassword, hash)
      : /^[a-f0-9]{32}$/i.test(hash) && crypto.timingSafeEqual(
        Buffer.from(hash.toLowerCase()), Buffer.from(crypto.createHash("md5").update(currentPassword).digest("hex")),
      );
    if (!matches) return res.status(400).json({ success: false, message: "La contraseña actual no es correcta" });
    const newHash = await bcrypt.hash(password, 12);
    const [result] = await pool.execute(
      "UPDATE ret_usr SET pass = ? WHERE id_usr = ? AND id = ? AND activo = 1 AND BINARY pass = ?",
      [newHash, ...account, hash],
    );
    if (!result.affectedRows) return res.status(409).json({ success: false, message: "La cuenta cambió. Vuelve a iniciar sesión e inténtalo de nuevo" });
    return res.json({ success: true, message: "Tu contraseña se actualizó correctamente" });
  } catch (error) { next(error); }
});

app.get("/api/auth/me", requireAuth, async (req, res, next) => {
  try {
    const [[user]] = await pool.execute(
      `SELECT u.id AS clave, u.email, u.id_perfil, u.activo, COALESCE(u.edicion, 0) AS edicion,
              d.nombre_comercial, d.giro, d.municipio, d.porcentaje_registro, COALESCE(d.visible, 0) AS visible, ${renewalCondition("d")} AS en_renovacion, COALESCE(d.aprobado, 0) AS aprobado
       FROM ret_usr u LEFT JOIN ret_datos_generales d ON d.clave = u.id
       WHERE u.id_usr = ? AND u.id = ? LIMIT 1`,
      [req.auth.sub, req.auth.clave],
    );
    if (!user || Number(user.activo) !== 1) return res.status(401).json({ success: false, message: "Sesión no válida" });
    res.status(200).json({ success: true, data: {
      ...user,
      edicion: Number(user.edicion), aprobado: Number(user.aprobado), visible: Number(user.visible), en_renovacion: Number(user.en_renovacion),
      puede_editar: Number(user.aprobado) !== 1 || Number(user.edicion) === 1,
      session_expires_at: Number(req.auth.exp) * 1000,
    } });
  } catch (error) {
    next(error);
  }
});

app.get("/api/mis-registros", requireAuth, async (req, res, next) => {
  try {
    const [[owner]] = await pool.execute(
      "SELECT email FROM ret_usr WHERE id_usr = ? AND id = ? AND activo = 1 LIMIT 1",
      [req.auth.sub, req.auth.clave],
    );
    if (!owner) return res.status(401).json({ success: false, message: "La sesión ya no es válida" });
    const [rows] = await pool.execute(
      `SELECT u.id AS clave, d.nombre_comercial, d.info_rfc AS rfc, d.porcentaje_registro, d.giro AS id_giro,
              COALESCE(u.edicion, 0) AS edicion, COALESCE(d.aprobado, 0) AS aprobado,
              g.resumen AS giro, m.municipio
       FROM ret_usr u
       JOIN ret_datos_generales d ON d.clave = u.id
       LEFT JOIN ret_giro g ON g.id_giro = d.giro
       LEFT JOIN ret_municipio m ON m.id_municipio = d.municipio
       WHERE LOWER(u.email) = LOWER(?) AND u.activo = 1
       ORDER BY d.fecha_registro DESC, d.id_pts DESC`,
      [owner.email],
    );
    res.status(200).json({
      success: true,
      data: rows.map((row) => ({ ...row, giro: decodeLegacyHtmlEntities(row.giro), actual: row.clave === req.auth.clave })),
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/mis-registros/:clave/seleccionar", requireAuth, async (req, res, next) => {
  const clave = String(req.params.clave || "").trim().toUpperCase();
  if (!/^RET\d{6,14}$/.test(clave)) return res.status(400).json({ success: false, message: "La clave RET no es válida" });
  try {
    const [[target]] = await pool.execute(
      `SELECT target.id_usr, target.id AS clave, target.id_perfil, target.email, COALESCE(target.edicion, 0) AS edicion,
              d.nombre_comercial, d.giro, d.municipio, d.porcentaje_registro, COALESCE(d.visible, 0) AS visible, ${renewalCondition("d")} AS en_renovacion, COALESCE(d.aprobado, 0) AS aprobado
       FROM ret_usr current_account
       JOIN ret_usr target ON LOWER(target.email) = LOWER(current_account.email) AND target.id = ? AND target.activo = 1
       JOIN ret_datos_generales d ON d.clave = target.id
       WHERE current_account.id_usr = ? AND current_account.id = ? AND current_account.activo = 1
       LIMIT 1`,
      [clave, req.auth.sub, req.auth.clave],
    );
    if (!target) return res.status(404).json({ success: false, message: "El establecimiento no pertenece a tu cuenta" });
    const secret = getJwtSecret();
    const remembered = req.auth.remembered === true;
    const maxAge = remembered ? USER_REMEMBERED_MAX_AGE : USER_SESSION_MAX_AGE;
    const token = jwt.sign(
      { sub: String(target.id_usr), clave: target.clave, perfil: target.id_perfil, remembered },
      secret,
      { algorithm: "HS256", expiresIn: Math.floor(maxAge / 1000), issuer: "ret-api", audience: "ret-web", jwtid: crypto.randomUUID() },
    );
    res.cookie(SESSION_COOKIE, token, {
      httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "strict", path: "/", maxAge,
    });
    res.status(200).json({ success: true, message: "Establecimiento seleccionado", data: {
      clave: target.clave,
      email: target.email,
      nombre_comercial: target.nombre_comercial,
      giro: target.giro,
      municipio: target.municipio,
      porcentaje_registro: target.porcentaje_registro,
      edicion: Number(target.edicion), aprobado: Number(target.aprobado), visible: Number(target.visible), en_renovacion: Number(target.en_renovacion),
      puede_editar: Number(target.aprobado) !== 1 || Number(target.edicion) === 1,
      session_expires_at: Date.now() + maxAge,
    } });
  } catch (error) {
    next(error);
  }
});

app.delete("/api/mis-registros/:clave", requireAuth, async (req, res, next) => {
  const clave = String(req.params.clave || "").trim().toUpperCase();
  if (!/^RET\d{6,14}$/.test(clave)) return res.status(400).json({ success: false, message: "La clave RET no es válida" });
  if (clave === req.auth.clave) return res.status(409).json({ success: false, message: "Selecciona otro establecimiento antes de eliminar el registro actual" });
  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[target]] = await connection.execute(
      `SELECT target.id_usr
       FROM ret_usr current_account
       JOIN ret_usr target ON LOWER(target.email) = LOWER(current_account.email) AND target.id = ? AND target.activo = 1
       WHERE current_account.id_usr = ? AND current_account.id = ? AND current_account.activo = 1
       LIMIT 1 FOR UPDATE`,
      [clave, req.auth.sub, req.auth.clave],
    );
    if (!target) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "El establecimiento no pertenece a tu cuenta" });
    }
    await connection.execute("UPDATE ret_usr SET activo = 0 WHERE id_usr = ?", [target.id_usr]);
    await connection.execute("UPDATE ret_datos_generales SET visible = 0 WHERE clave = ?", [clave]);
    await connection.commit();
    res.status(200).json({ success: true, message: "El registro fue desactivado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally {
    if (connection) connection.release();
  }
});

app.post("/api/auth/logout", requireAuth, (req, res) => {
  res.clearCookie(SESSION_COOKIE, { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "strict", path: "/" });
  res.status(200).json({ success: true });
});

const reverseGeocodeLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 40,
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, message: "Realizaste demasiadas consultas de ubicación. Intenta nuevamente más tarde" },
});

app.get("/api/geocodificacion/reversa", requireAuth, reverseGeocodeLimiter, async (req, res, next) => {
  try {
    const latitud = Number(req.query.latitud);
    const longitud = Number(req.query.longitud);
    if (!Number.isFinite(latitud) || !Number.isFinite(longitud) || latitud < -90 || latitud > 90 || longitud < -180 || longitud > 180) {
      return res.status(400).json({ success: false, message: "Las coordenadas no son válidas" });
    }
    const endpoint = new URL("https://nominatim.openstreetmap.org/reverse");
    endpoint.search = new URLSearchParams({
      format: "jsonv2",
      addressdetails: "1",
      zoom: "18",
      lat: latitud.toFixed(7),
      lon: longitud.toFixed(7),
      "accept-language": "es",
    }).toString();
    const contact = String(process.env.GEOCODING_CONTACT_EMAIL || process.env.MAIL_USER || "").trim();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    let response;
    try {
      response = await fetch(endpoint, {
        signal: controller.signal,
        headers: {
          Accept: "application/json",
          "User-Agent": `RET-Guanajuato/1.0${contact ? ` (${contact})` : ""}`,
        },
      });
    } finally {
      clearTimeout(timeout);
    }
    if (!response.ok) return res.status(502).json({ success: false, message: "El servicio de ubicación no respondió correctamente" });
    const result = await response.json();
    const address = result?.address || {};
    const clean = (value, max = 120) => String(value || "").trim().slice(0, max);
    res.setHeader("Cache-Control", "no-store");
    return res.status(200).json({ success: true, data: {
      calle: clean(address.road || address.pedestrian || address.residential || address.footway || address.path),
      numero: clean(address.house_number, 10),
      colonia: clean(address.suburb || address.neighbourhood || address.quarter || address.residential || address.village, 50),
      cp: clean(address.postcode, 10),
    } });
  } catch (error) {
    if (error.name === "AbortError") return res.status(504).json({ success: false, message: "La consulta de ubicación tardó demasiado" });
    next(error);
  }
});

app.get("/api/form/datos-generales", requireAuth, async (req, res, next) => {
  try {
    const [[data]] = await pool.execute(
      `SELECT d.nombre_comercial, d.contacto, d.tipo_persona, d.info_rfc, d.razon_social,
              d.representante_moral, d.idgiro_subrubro, d.calle, d.numero, d.interior, d.colonia,
              d.municipio, m.municipio AS municipio_nombre, d.cp, d.telefono,
              d.telefono_comercial, d.telefono2, d.web, d.correo, d.correo_atncli,
              d.facebook, d.twitter, d.h, d.m, d.tesoros, d.iso, d.punto_limpio,
              d.anfitrion, d.estandares, d.otro, d.otrocertificacion, d.descripcion,
              d.protesto_juridico, d.aviso_descripcion,
              d.latitud, d.longitud, d.giro
       FROM ret_datos_generales d
       LEFT JOIN ret_municipio m ON m.id_municipio = d.municipio
       WHERE d.clave = ? LIMIT 1`,
      [req.auth.clave],
    );
    if (!data) return res.status(404).json({ success: false, message: "No se encontró el establecimiento" });
    const [subrubros] = await pool.execute(
      "SELECT idgiro_subrubro, descripcion FROM ret_giro_subrubro WHERE id_giro = ? ORDER BY descripcion",
      [data.giro],
    );
    res.status(200).json({ success: true, data, subrubros });
  } catch (error) {
    next(error);
  }
});

app.put("/api/form/datos-generales", requireAuth, requireEditableUser, async (req, res, next) => {
  const text = (name, max) => String(req.body[name] ?? "").trim().slice(0, max);
  const required = ["contacto", "razon_social", "calle", "numero", "colonia", "cp", "telefono", "telefono_comercial", "correo_atncli", "descripcion"];
  if (required.some((field) => !text(field, 300))) {
    return res.status(400).json({ success: false, message: "Completa todos los campos obligatorios" });
  }
  const tipoPersona = Number.parseInt(req.body.tipo_persona, 10);
  const representanteMoral = tipoPersona === 2 ? text("representante_moral", 60) : "";
  if (tipoPersona === 2 && !representanteMoral) {
    return res.status(400).json({ success: false, message: "Ingresa el nombre del representante legal" });
  }
  const requestedSubrubro = Number.parseInt(req.body.idgiro_subrubro, 10);
  const latitud = Number(req.body.latitud);
  const rawLongitud = Number(req.body.longitud);
  const longitud = rawLongitud > 0 ? -rawLongitud : rawLongitud;
  if (![1, 2].includes(tipoPersona)) {
    return res.status(400).json({ success: false, message: "Selecciona un tipo de persona válido" });
  }
  const accepted = (name) => req.body[name] === true || req.body[name] === 1 || req.body[name] === "1";
  if (!accepted("protesto_juridico") || !accepted("aviso_descripcion")) {
    return res.status(400).json({ success: false, message: "Debes aceptar ambas declaraciones obligatorias" });
  }
  if (!Number.isFinite(latitud) || !Number.isFinite(longitud) || latitud < 14 || latitud > 33 || longitud < -119 || longitud > -86) {
    return res.status(400).json({ success: false, message: "Selecciona una ubicación válida en el mapa" });
  }
  try {
    const [giroRows] = await pool.execute(
      `SELECT d.giro, s.idgiro_subrubro FROM ret_datos_generales d
       LEFT JOIN ret_giro_subrubro s ON s.id_giro = d.giro
       WHERE d.clave = ?`,
      [req.auth.clave],
    );
    if (Number(giroRows[0]?.giro) === 17 && ["web", "facebook", "twitter"].some((name) => !text(name, 250))) {
      return res.status(400).json({ success: false, message: "Para hospedaje a través de plataformas digitales, captura el sitio web, Facebook y Twitter / X" });
    }
    const availableSubrubros = giroRows.filter((row) => row.idgiro_subrubro != null);
    const hasSubrubros = availableSubrubros.length > 0;
    const validSubrubro = hasSubrubros && Number.isInteger(requestedSubrubro) &&
      availableSubrubros.some((item) => Number(item.idgiro_subrubro) === requestedSubrubro);
    if (hasSubrubros && !validSubrubro) {
      return res.status(400).json({ success: false, message: "Selecciona un subrubro válido para el giro" });
    }
    const subrubro = hasSubrubros ? requestedSubrubro : 0;
    const bool = (name) => req.body[name] === true || req.body[name] === 1 || req.body[name] === "1" ? 1 : 0;
    await pool.execute(
      `UPDATE ret_datos_generales SET
        porcentaje_registro=10, contacto=?, tipo_persona=?, razon_social=?, representante_moral=?, idgiro_subrubro=?,
        calle=?, numero=?, interior=?, colonia=?, cp=?, telefono=?, telefono_comercial=?,
        telefono2=?, web=?, correo_atncli=?, facebook=?, twitter=?, h=?, m=?, tesoros=?,
        iso=?, punto_limpio=?, anfitrion=?, estandares=?, otro=?, otrocertificacion=?,
        descripcion=?, latitud=?, longitud=?, protesto_juridico=?, aviso_descripcion=? WHERE clave=?`,
      [text("contacto", 100), tipoPersona, text("razon_social", 255), representanteMoral, subrubro,
       text("calle", 120), text("numero", 10), text("interior", 5), text("colonia", 50), text("cp", 10),
       text("telefono", 10), text("telefono_comercial", 10), text("telefono2", 10), text("web", 50),
       text("correo_atncli", 120), text("facebook", 250), text("twitter", 250), bool("h"), bool("m"),
       bool("tesoros"), bool("iso"), bool("punto_limpio"), bool("anfitrion"), bool("estandares"), bool("otro"),
       text("otrocertificacion", 50), text("descripcion", 10000), String(latitud), String(longitud),
       bool("protesto_juridico"), bool("aviso_descripcion"), req.auth.clave],
    );
    res.status(200).json({ success: true, message: "Datos generales guardados correctamente" });
  } catch (error) {
    next(error);
  }
});

app.get("/api/form/datos-tecnicos", requireAuth, async (req, res, next) => {
  try {
    const [[data]] = await pool.execute(
      `SELECT t.fijos_h, t.fijos_m, t.tempo_h, t.tempo_m, t.disca_h, t.disca_m,
              t.capacita, t.cert_med, t.inst_disca, t.lgbttit, t.pet_friendly,
              t.inversion, COALESCE(NULLIF(t.inicio_opera, ''), DATE_FORMAT(d.fecha_inicio_operacion, '%Y-%m-%d')) AS inicio_opera,
              t.organizacion, t.local, t.regional, t.nacional, t.internacional, t.cadenaper
       FROM ret_frm_tecnicos t
       LEFT JOIN ret_datos_generales d ON d.clave = t.clave
       WHERE t.clave = ? LIMIT 1`,
      [req.auth.clave],
    );
    if (!data) return res.status(404).json({ success: false, message: "No se encontró el formulario técnico" });
    res.status(200).json({ success: true, data });
  } catch (error) {
    next(error);
  }
});

app.put("/api/form/datos-tecnicos", requireAuth, requireEditableUser, async (req, res, next) => {
  const count = (name) => Number.parseInt(req.body[name], 10);
  const counts = ["fijos_h", "fijos_m", "tempo_h", "tempo_m", "disca_h", "disca_m"];
  if (counts.some((name) => !Number.isInteger(count(name)) || count(name) < 0 || count(name) > 9999)) {
    return res.status(400).json({ success: false, message: "Las cantidades de personal deben ser números entre 0 y 9999" });
  }
  const binary = (name) => {
    const value = String(req.body[name] ?? "").toUpperCase();
    return value === "1" || value === "SI" ? 1 : value === "0" || value === "NO" ? 0 : null;
  };
  const yesNoFields = ["capacita", "cert_med", "inst_disca", "lgbttit", "pet_friendly"];
  if (yesNoFields.some((name) => binary(name) === null)) {
    return res.status(400).json({ success: false, message: "Selecciona una opción en todos los campos obligatorios" });
  }
  const inversion = String(req.body.inversion || "").trim().slice(0, 30);
  const inicioOpera = String(req.body.inicio_opera || "").trim();
  const organizacion = String(req.body.organizacion || "").trim().slice(0, 22);
  if (!inversion || !organizacion || !/^\d{4}-\d{2}-\d{2}$/.test(inicioOpera)) {
    return res.status(400).json({ success: false, message: "Completa inversión, organización y fecha de inicio" });
  }
  const market = (name) => req.body[name] === true || req.body[name] === 1 || req.body[name] === "1" ? 1 : 0;
  const markets = [market("local"), market("regional"), market("nacional"), market("internacional")];
  if (!markets.some(Boolean)) {
    return res.status(400).json({ success: false, message: "Selecciona al menos un tipo de mercado" });
  }
  try {
    const [result] = await pool.execute(
      `UPDATE ret_frm_tecnicos SET porcentaje_registro=10,
        fijos_h=?, fijos_m=?, tempo_h=?, tempo_m=?, disca_h=?, disca_m=?, capacita=?,
        cert_med=?, inst_disca=?, lgbttit=?, pet_friendly=?, inversion=?, inicio_opera=?,
        organizacion=?, local=?, regional=?, nacional=?, internacional=?, cadenaper=?
       WHERE clave=?`,
      [count("fijos_h"), count("fijos_m"), count("tempo_h"), count("tempo_m"), count("disca_h"), count("disca_m"),
       binary("capacita"), binary("cert_med"), binary("inst_disca") ? "SI" : "NO", binary("lgbttit") ? "SI" : "NO",
       binary("pet_friendly") ? "SI" : "NO", inversion, inicioOpera, organizacion,
       markets[0], markets[1], markets[2], markets[3], String(req.body.cadenaper || "").trim().slice(0, 150), req.auth.clave],
    );
    if (!result.affectedRows) return res.status(404).json({ success: false, message: "No se encontró el formulario técnico" });
    res.status(200).json({ success: true, message: "Datos técnicos guardados correctamente" });
  } catch (error) {
    next(error);
  }
});

app.get("/api/form/datos-legales", requireAuth, async (req, res, next) => {
  try {
    const [[row]] = await pool.execute(
      `SELECT a.rfc, a.curp, a.ife, a.licencia_suelo, a.escritura_publica,
              a.acta_constitutiva, a.rfc_legal, a.domicilio, a.protocolo_higiene,
              a.credencial_guia, a.carta_protesta,
              d.tipo_persona, d.giro
       FROM ret_archivo_legal a JOIN ret_datos_generales d ON d.clave = a.clave
       WHERE a.clave = ? LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el expediente legal" });
    const files = Object.fromEntries(Object.keys(LEGAL_FIELDS).map((field) => [field, Boolean(row[field])]));
    res.status(200).json({ success: true, data: { files, tipo_persona: row.tipo_persona, giro: row.giro } });
  } catch (error) {
    next(error);
  }
});

app.get("/api/form/datos-legales/archivo/:field", requireAuth, async (req, res, next) => {
  const column = LEGAL_FIELDS[req.params.field];
  if (!column) return res.status(404).json({ success: false, message: "Archivo no válido" });
  try {
    const [[row]] = await pool.query("SELECT ?? AS file_path FROM ret_archivo_legal WHERE clave = ? LIMIT 1", [column, req.auth.clave]);
    if (!row?.file_path) return res.status(404).json({ success: false, message: "Archivo no encontrado" });
    await sendStoredObject(res, row.file_path, `${column}-${req.auth.clave}${path.extname(row.file_path) || ""}`, true);
  } catch (error) {
    next(error);
  }
});

app.post("/api/form/datos-legales", requireAuth, requireEditableUser, legalUpload.fields(Object.keys(LEGAL_FIELDS).map((name) => ({ name, maxCount: 1 }))), async (req, res, next) => {
  const uploadedFiles = Object.values(req.files || {}).flat();
  const uploadedS3Keys = [];
  const cleanTemporaryFiles = async () => Promise.all(uploadedFiles.map((file) => fsp.unlink(file.path).catch(() => {})));
  try {
    const signatures = { "application/pdf": Buffer.from("%PDF"), "image/png": Buffer.from([0x89, 0x50, 0x4e, 0x47]), "image/jpeg": Buffer.from([0xff, 0xd8, 0xff]) };
    for (const file of uploadedFiles) {
      const handle = await fsp.open(file.path, "r");
      const header = Buffer.alloc(4);
      await handle.read(header, 0, 4, 0);
      await handle.close();
      const expected = signatures[file.mimetype];
      if (!expected || !header.subarray(0, expected.length).equals(expected)) {
        await cleanTemporaryFiles();
        return res.status(400).json({ success: false, message: "Uno de los archivos no coincide con su formato declarado" });
      }
    }

    const [[current]] = await pool.execute(
      `SELECT a.rfc, a.curp, a.ife, a.licencia_suelo, a.escritura_publica,
              a.acta_constitutiva, a.rfc_legal, a.domicilio, a.protocolo_higiene,
              a.credencial_guia, a.carta_protesta,
              d.tipo_persona, d.giro
       FROM ret_archivo_legal a JOIN ret_datos_generales d ON d.clave = a.clave
       WHERE a.clave = ? LIMIT 1`,
      [req.auth.clave],
    );
    if (!current) {
      await cleanTemporaryFiles();
      return res.status(404).json({ success: false, message: "No se encontró el expediente legal" });
    }
    const incoming = (field) => Boolean(req.files?.[field]?.[0]);
    const required = requiredLegalFields(current.giro, current.tipo_persona);
    const missing = required.filter((field) => !current[field] && !incoming(field));
    if (missing.length) {
      await cleanTemporaryFiles();
      return res.status(400).json({ success: false, message: "Adjunta todos los documentos obligatorios" });
    }

    const extensions = { "application/pdf": ".pdf", "image/png": ".png", "image/jpeg": ".jpg" };
    const updates = [];
    const values = [];
    for (const [field, files] of Object.entries(req.files || {})) {
      const file = files[0];
      const filename = `${field}-${crypto.randomUUID()}${extensions[file.mimetype]}`;
      const key = `${S3_PREFIX}/${req.auth.clave}/documentos/${filename}`;
      await putS3Object({ key, body: await fsp.readFile(file.path), contentType: file.mimetype, filename });
      uploadedS3Keys.push(key);
      await fsp.unlink(file.path).catch(() => {});
      updates.push("?? = ?");
      values.push(LEGAL_FIELDS[field], key);
    }
    if (updates.length) {
      await pool.query(`UPDATE ret_archivo_legal SET porcentaje_registro = 40, ${updates.join(", ")} WHERE clave = ?`, [...values, req.auth.clave]);
    } else {
      await pool.execute("UPDATE ret_archivo_legal SET porcentaje_registro = 40 WHERE clave = ?", [req.auth.clave]);
    }
    await Promise.all(Object.keys(req.files || {}).map((field) => deleteS3Object(current[field]).catch(() => {})));
    res.status(200).json({ success: true, message: "Documentos legales guardados correctamente" });
  } catch (error) {
    await cleanTemporaryFiles();
    await Promise.all(uploadedS3Keys.map((key) => deleteS3Object(key).catch(() => {})));
    next(error);
  }
});

app.get("/api/form/datos-graficos", requireAuth, async (req, res, next) => {
  try {
    const [[row]] = await pool.execute(
      "SELECT imagen_promocional, logo, imagen1, imagen2, imagen3, promocion_gtomx FROM ret_archivo_legal WHERE clave = ? LIMIT 1",
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el expediente gráfico" });
    const files = Object.fromEntries(Object.keys(GRAPHIC_FIELDS).map((field) => [field, Boolean(row[field])]));
    res.status(200).json({ success: true, data: { files, promocion_gtomx: row.promocion_gtomx } });
  } catch (error) {
    next(error);
  }
});

app.get("/api/form/datos-graficos/archivo/:field", requireAuth, async (req, res, next) => {
  const column = GRAPHIC_FIELDS[req.params.field];
  if (!column) return res.status(404).json({ success: false, message: "Imagen no válida" });
  try {
    const [[row]] = await pool.query("SELECT ?? AS file_path FROM ret_archivo_legal WHERE clave = ? LIMIT 1", [column, req.auth.clave]);
    if (!row?.file_path) return res.status(404).json({ success: false, message: "Imagen no encontrada" });
    await sendStoredObject(res, row.file_path, `${column}-${req.auth.clave}${path.extname(row.file_path) || ".jpg"}`, true);
  } catch (error) {
    next(error);
  }
});

app.post("/api/form/datos-graficos", requireAuth, requireEditableUser, graphicUpload.fields(Object.keys(GRAPHIC_FIELDS).map((name) => ({ name, maxCount: 1 }))), async (req, res, next) => {
  const uploadedFiles = Object.values(req.files || {}).flat();
  const uploadedS3Keys = [];
  const cleanTemporaryFiles = async () => Promise.all(uploadedFiles.map((file) => fsp.unlink(file.path).catch(() => {})));
  try {
    const acceptsPromotion = req.body.promocion_gtomx === "1" || req.body.promocion_gtomx === "true";
    if (!acceptsPromotion) {
      await cleanTemporaryFiles();
      return res.status(400).json({ success: false, message: "Debes aceptar la validación de la imagen promocional" });
    }
    for (const file of uploadedFiles) {
      const buffer = await fsp.readFile(file.path);
      const dimensions = getImageDimensions(buffer, file.mimetype);
      if (!dimensions) {
        await cleanTemporaryFiles();
        return res.status(400).json({ success: false, message: "Una imagen no coincide con el formato PNG o JPG" });
      }
      if (dimensions.width > 5000 || dimensions.height > 5000) {
        await cleanTemporaryFiles();
        return res.status(400).json({ success: false, message: "Las imágenes no deben superar 5000 × 5000 píxeles" });
      }
    }
    const [[current]] = await pool.execute(
      "SELECT imagen_promocional, logo, imagen1, imagen2 FROM ret_archivo_legal WHERE clave = ? LIMIT 1",
      [req.auth.clave],
    );
    if (!current) {
      await cleanTemporaryFiles();
      return res.status(404).json({ success: false, message: "No se encontró el expediente gráfico" });
    }
    const required = ["imagen_promocional", "logo", "imagen1", "imagen2"];
    if (required.some((field) => !current[field] && !req.files?.[field]?.[0])) {
      await cleanTemporaryFiles();
      return res.status(400).json({ success: false, message: "Adjunta todas las imágenes obligatorias" });
    }
    const updates = [];
    const values = [];
    for (const [field, files] of Object.entries(req.files || {})) {
      const file = files[0];
      const extension = file.mimetype === "image/png" ? ".png" : ".jpg";
      const filename = `${field}-${crypto.randomUUID()}${extension}`;
      const key = `${S3_PREFIX}/${req.auth.clave}/imagenes/${filename}`;
      await putS3Object({ key, body: await fsp.readFile(file.path), contentType: file.mimetype, filename });
      uploadedS3Keys.push(key);
      await fsp.unlink(file.path).catch(() => {});
      updates.push("?? = ?");
      values.push(GRAPHIC_FIELDS[field], key);
    }
    const connection = await pool.getConnection();
    let completed;
    try {
      await connection.beginTransaction();
      const assignments = ["porcentaje_registro=60", "promocion_gtomx=1", ...updates];
      await connection.query(`UPDATE ret_archivo_legal SET ${assignments.join(", ")} WHERE clave=?`, [...values, req.auth.clave]);
      [completed] = await connection.execute(
        "UPDATE ret_datos_generales d JOIN ret_usr u ON u.id = d.clave SET d.porcentaje_registro = 100, u.porcentaje_registro = 100, d.concluido = 1, d.renovar = 0 WHERE d.clave = ? AND u.id_usr = ? AND d.giro = 8",
        [req.auth.clave, req.auth.sub],
      );
      await connection.commit();
    } catch (error) {
      await connection.rollback();
      throw error;
    } finally {
      connection.release();
    }
    await Promise.all(Object.keys(req.files || {}).map((field) => deleteS3Object(current[field]).catch(() => {})));
    res.status(200).json({ success: true, message: completed.affectedRows ? "Registro completado al 100%" : "Documentación gráfica guardada correctamente" });
  } catch (error) {
    await cleanTemporaryFiles();
    await Promise.all(uploadedS3Keys.map((key) => deleteS3Object(key).catch(() => {})));
    next(error);
  }
});

const HOSPEDAJE_CHECKBOXES = Object.freeze([
  "cocineta", "cocinetaparcial", "aireacondicionado", "ventilador", "tv", "telefono",
  "minibar", "cable", "cajafuerte", "jacuzzi", "aguacaliente", "cafeteria", "restaurante",
  "cocinaindustrial", "banquete", "salon", "alberca", "chapoteadero", "area", "juego",
  "actividad", "bar", "boutique", "regalo", "tabaqueria", "internet", "sala", "gimnasio",
  "lavanderia", "tintoreria", "elevador", "acceso", "agencia", "spa", "room", "floreria",
  "arrendadora", "golf", "tenis", "ejecutivo", "estacionamiento",
]);
const HOSPEDAJE_ESTABLECIMIENTOS = Object.freeze(["Hotel", "Motel", "Resorts", "Hostal - Posada", "Albergue", "Amueblados", "Campamentos", "Trailer Parks", "Suites", "Villas", "Bungalows", "Casa de Huéspedes"]);
const HOSPEDAJE_TIPOS = Object.freeze(["Boutique", "Negocios", "Tradicional", "Tránsito", "Vacacional"]);
const HOSPEDAJE_TIPOS2 = Object.freeze(["Independiente", "Operadora"]);

app.get("/api/form/hospedaje", requireAuth, async (req, res, next) => {
  try {
    const [[business]] = await pool.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1", [req.auth.clave]);
    if (!business || Number(business.giro) !== 1) return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Hospedaje" });
    const [[row]] = await pool.execute("SELECT * FROM ret_frm_hospedaje WHERE clave = ? LIMIT 1", [req.auth.clave]);
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de hospedaje" });
    res.status(200).json({ success: true, data: row });
  } catch (error) {
    next(error);
  }
});

app.put("/api/form/hospedaje", requireAuth, requireEditableUser, async (req, res, next) => {
  const establecimiento = String(req.body.establecimiento || "").trim();
  const tipo = String(req.body.tipo || "").trim();
  const tipo2 = String(req.body.tipo2 || "").trim();
  const cuartos = Number.parseInt(req.body.cuartos, 10);
  const pisos = Number.parseInt(req.body.pisos, 10);
  const nocajon = req.body.nocajon === "" || req.body.nocajon == null ? null : Number.parseInt(req.body.nocajon, 10);
  const tipocajon = String(req.body.tipocajon || "").trim();
  const seguro = Number.parseInt(req.body.seguro, 10);
  const aseguradora = String(req.body.aseguradora || "").trim();
  const unidad = req.body.unidad === "" || req.body.unidad == null ? null : Number.parseInt(req.body.unidad, 10);
  if (!HOSPEDAJE_ESTABLECIMIENTOS.includes(establecimiento) || !HOSPEDAJE_TIPOS.includes(tipo) || !HOSPEDAJE_TIPOS2.includes(tipo2)) {
    return res.status(400).json({ success: false, message: "Selecciona las opciones obligatorias de hospedaje" });
  }
  if (![cuartos, pisos].every(Number.isInteger) || cuartos < 0 || pisos < 0 || cuartos > 999999 || pisos > 999) {
    return res.status(400).json({ success: false, message: "El número de habitaciones o pisos no es válido" });
  }
  if (![0, 1].includes(seguro) || (seguro === 1 && !aseguradora)) return res.status(400).json({ success: false, message: "Indica el seguro y la aseguradora" });
  if (nocajon !== null && (!Number.isInteger(nocajon) || nocajon < 0 || nocajon > 9999)) return res.status(400).json({ success: false, message: "El número de cajones no es válido" });
  if (tipocajon && !["Interno", "Externo"].includes(tipocajon)) return res.status(400).json({ success: false, message: "El tipo de estacionamiento no es válido" });
  if (unidad !== null && ![0, 1].includes(unidad)) return res.status(400).json({ success: false, message: "La opción de paraderos no es válida" });

  const connection = await pool.getConnection();
  try {
    await connection.beginTransaction();
    const [[business]] = await connection.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? FOR UPDATE", [req.auth.clave]);
    if (!business || Number(business.giro) !== 1) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Hospedaje" });
    }
    const checkboxAssignments = HOSPEDAJE_CHECKBOXES.map((field) => `\`${field}\` = ?`).join(", ");
    const checkboxValues = HOSPEDAJE_CHECKBOXES.map((field) => Number(req.body[field]) === 1 ? 1 : 0);
    const [result] = await connection.execute(
      `UPDATE ret_frm_hospedaje SET establecimiento=?, tipo=?, tipo2=?, cuartos=?, pisos=?, ${checkboxAssignments}, nocajon=?, tipocajon=?, seguro=?, aseguradora=?, unidad=?, porcentaje_registro=80 WHERE clave=?`,
      [establecimiento, tipo, tipo2, cuartos, pisos, ...checkboxValues, nocajon, tipocajon || null, seguro, seguro ? aseguradora : null, unidad, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de hospedaje" });
    }
    await connection.execute(
      "UPDATE ret_datos_generales SET porcentaje_registro = 100, concluido = 1, renovar = 0 WHERE clave = ?",
      [req.auth.clave],
    );
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de hospedaje guardado correctamente" });
  } catch (error) {
    await connection.rollback();
    next(error);
  } finally {
    connection.release();
  }
});

const AGENCIA_MODALIDADES = Object.freeze(["Minorista", "Emisora", "Receptora", "Operadores", "Mayorista", "Sub Agencias"]);
const AGENCIA_SEGMENTOS = Object.freeze(["Aventura y Naturaleza", "Turismo Cultural", "Turismo de Negocios", "Reuniones", "Historia y Cultura", "Historia", "Turismo Deportivo", "Salud", "Rural", "Gastronómico"]);

app.get("/api/form/agencia", requireAuth, async (req, res, next) => {
  try {
    const [[row]] = await pool.execute(
      `SELECT a.modalidad, a.segmento, a.asociacion, a.nombre_asociacion, a.porcentaje_registro
       FROM ret_frm_agencia a JOIN ret_datos_generales d ON d.clave = a.clave
       WHERE a.clave = ? AND d.giro = 2 LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de agencia de viajes" });
    res.status(200).json({ success: true, data: row });
  } catch (error) {
    next(error);
  }
});

app.put("/api/form/agencia", requireAuth, requireEditableUser, async (req, res, next) => {
  const modalidad = String(req.body.modalidad || "").trim();
  const segmento = String(req.body.segmento || "").trim();
  const asociacion = Number.parseInt(req.body.asociacion, 10);
  const nombreAsociacion = String(req.body.nombre_asociacion || "").trim();
  if (!AGENCIA_MODALIDADES.includes(modalidad)) return res.status(400).json({ success: false, message: "Selecciona una modalidad válida" });
  if (!AGENCIA_SEGMENTOS.includes(segmento)) return res.status(400).json({ success: false, message: "Selecciona un segmento válido" });
  if (![0, 1].includes(asociacion)) return res.status(400).json({ success: false, message: "Indica si perteneces a una asociación" });
  if (asociacion === 1 && (!nombreAsociacion || nombreAsociacion.length > 100)) {
    return res.status(400).json({ success: false, message: "Captura el nombre de la asociación" });
  }

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[business]] = await connection.execute(
      "SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1 FOR UPDATE",
      [req.auth.clave],
    );
    if (!business || Number(business.giro) !== 2) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Agencia de viajes" });
    }
    const [result] = await connection.execute(
      `UPDATE ret_frm_agencia
       SET modalidad = ?, segmento = ?, asociacion = ?, nombre_asociacion = ?, porcentaje_registro = 100
       WHERE clave = ?`,
      [modalidad, segmento, asociacion, asociacion ? nombreAsociacion : null, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de agencia de viajes" });
    }
    await connection.execute(
      "UPDATE ret_datos_generales SET concluido = 1, renovar = 0, autoclasificacion = ?, porcentaje_registro = 100 WHERE clave = ?",
      [modalidad, req.auth.clave],
    );
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de agencia de viajes guardado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally {
    if (connection) connection.release();
  }
});

const GUIA_CLASIFICACIONES = Object.freeze([
  "Local", "General", "Naturaleza", "Guía Especializado en actividad específica",
  "Especializado en Actividades específicas de Naturaleza y/o Aventura", "Guía Especializado",
]);
const GUIA_TIPOS = Object.freeze(["tip_historia", "tip_arte", "tip_cultura", "tip_museos", "tip_religiosos", "tip_compras", "tip_aventura"]);
const GUIA_IDIOMAS = Object.freeze(["esp", "fra", "eng", "ita", "ale", "cor", "por"]);

app.get("/api/form/guia", requireAuth, async (req, res, next) => {
  try {
    const [[row]] = await pool.execute(
      `SELECT g.guia, g.tip_historia, g.tip_arte, g.tip_cultura, g.tip_museos,
              g.tip_religiosos, g.tip_compras, g.tip_aventura, g.num_credencial,
              g.nombre_asociacion, g.esp, g.fra, g.eng, g.ita, g.ale, g.cor, g.por,
              g.otro_idioma, g.porcentaje_registro
       FROM ret_frm_guia g JOIN ret_datos_generales d ON d.clave = g.clave
       WHERE g.clave = ? AND d.giro = 3 LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de guía de turistas" });
    res.status(200).json({ success: true, data: row });
  } catch (error) {
    next(error);
  }
});

app.put("/api/form/guia", requireAuth, requireEditableUser, async (req, res, next) => {
  const guia = String(req.body.guia || "").trim();
  const numCredencial = String(req.body.num_credencial || "").trim();
  const nombreAsociacion = String(req.body.nombre_asociacion || "").trim();
  const otroIdioma = String(req.body.otro_idioma || "").trim();
  const tipos = GUIA_TIPOS.map((field) => Number(req.body[field]) === 1 ? 1 : 0);
  const idiomas = GUIA_IDIOMAS.map((field) => Number(req.body[field]) === 1 ? 1 : 0);
  if (!GUIA_CLASIFICACIONES.includes(guia)) return res.status(400).json({ success: false, message: "Selecciona una clasificación de guía válida" });
  if (!numCredencial || numCredencial.length > 50) return res.status(400).json({ success: false, message: "Captura un número de credencial válido" });
  if (nombreAsociacion.length > 100) return res.status(400).json({ success: false, message: "El nombre de la asociación no debe superar 100 caracteres" });
  if (otroIdioma.length > 50) return res.status(400).json({ success: false, message: "El otro idioma no debe superar 50 caracteres" });
  if (!tipos.some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos un tipo de recorrido" });
  if (!idiomas.some(Boolean) && !otroIdioma) return res.status(400).json({ success: false, message: "Selecciona o captura al menos un idioma" });

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[business]] = await connection.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1 FOR UPDATE", [req.auth.clave]);
    if (!business || Number(business.giro) !== 3) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Guías de turistas" });
    }
    const typeAssignments = GUIA_TIPOS.map((field) => `\`${field}\` = ?`).join(", ");
    const languageAssignments = GUIA_IDIOMAS.map((field) => `\`${field}\` = ?`).join(", ");
    const [result] = await connection.execute(
      `UPDATE ret_frm_guia SET guia = ?, ${typeAssignments}, num_credencial = ?, nombre_asociacion = ?,
              ${languageAssignments}, otro_idioma = ?, porcentaje_registro = 100 WHERE clave = ?`,
      [guia, ...tipos, numCredencial, nombreAsociacion || null, ...idiomas, otroIdioma || null, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de guía de turistas" });
    }
    await connection.execute(
      "UPDATE ret_datos_generales SET concluido = 1, renovar = 0, autoclasificacion = ?, porcentaje_registro = 100 WHERE clave = ?",
      [guia, req.auth.clave],
    );
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de guía de turistas guardado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally {
    if (connection) connection.release();
  }
});

const PROMOTOR_ZONAS = Object.freeze(["Establecimiento", "Local", "Via", "Aventura"]);

app.get("/api/form/promotores", requireAuth, async (req, res, next) => {
  try {
    const [[row]] = await pool.execute(
      `SELECT p.licencia, p.zona, p.convenio, p.txt_convenio, p.porcentaje_registro
       FROM ret_frm_promotores p JOIN ret_datos_generales d ON d.clave = p.clave
       WHERE p.clave = ? AND d.giro = 4 LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de operador de eventos" });
    res.status(200).json({ success: true, data: row });
  } catch (error) {
    next(error);
  }
});

app.put("/api/form/promotores", requireAuth, requireEditableUser, async (req, res, next) => {
  const licencia = Number.parseInt(req.body.licencia, 10);
  const zona = String(req.body.zona || "").trim();
  const convenio = Number.parseInt(req.body.convenio, 10);
  const txtConvenio = String(req.body.txt_convenio || "").trim();
  if (![0, 1].includes(licencia)) return res.status(400).json({ success: false, message: "Indica si cuentas con licencia" });
  if (!PROMOTOR_ZONAS.includes(zona)) return res.status(400).json({ success: false, message: "Selecciona una zona válida" });
  if (![0, 1].includes(convenio)) return res.status(400).json({ success: false, message: "Indica si cuentas con convenio" });
  if (convenio === 1 && (!txtConvenio || txtConvenio.length > 50)) {
    return res.status(400).json({ success: false, message: "Captura la descripción del convenio" });
  }

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[business]] = await connection.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1 FOR UPDATE", [req.auth.clave]);
    if (!business || Number(business.giro) !== 4) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Operador y organizador de eventos" });
    }
    const [result] = await connection.execute(
      `UPDATE ret_frm_promotores
       SET licencia = ?, zona = ?, convenio = ?, txt_convenio = ?, porcentaje_registro = 100
       WHERE clave = ?`,
      [licencia, zona, convenio, convenio ? txtConvenio : null, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de operador de eventos" });
    }
    await connection.execute(
      "UPDATE ret_datos_generales SET concluido = 1, renovar = 0, porcentaje_registro = 100 WHERE clave = ?",
      [req.auth.clave],
    );
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de operador de eventos guardado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally {
    if (connection) connection.release();
  }
});

const RESTAURANTE_TIPOS = Object.freeze(["Restaurante", "Cafeteria", "Bar/Cantina", "Bares y Cantinas", "Centro Nocturno"]);
const RESTAURANTE_COCINAS = Object.freeze(["Mexicana", "Internacional", "Otros", "Asiática", "Italiana", "Carnes", "Del Mar", "Del_Mar"]);
const RESTAURANTE_CHECKBOXES = Object.freeze(["hro_matutino", "hro_vespertino", "hro_diurno", "hro_nocturno", "op_mesa", "op_autoservicio", "op_buffete", "op_alacarta"]);

app.get("/api/form/restaurantes", requireAuth, async (req, res, next) => {
  try {
    const [[row]] = await pool.execute(
      `SELECT r.licencia, r.num_licencia, r.permiso, r.tipo_servicio, r.num_bebidas,
              r.hro_matutino, r.hro_vespertino, r.hro_diurno, r.hro_nocturno,
              r.num_potenciales, r.num_mesas, r.op_mesa, r.op_autoservicio,
              r.op_buffete, r.op_alacarta, r.tipo_establecimiento, r.tipo_cocina,
              r.porcentaje_registro
       FROM ret_frm_restaurantes r JOIN ret_datos_generales d ON d.clave = r.clave
       WHERE r.clave = ? AND d.giro = 5 LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de alimentos y bebidas" });
    res.status(200).json({ success: true, data: row });
  } catch (error) {
    next(error);
  }
});

app.put("/api/form/restaurantes", requireAuth, requireEditableUser, async (req, res, next) => {
  const licencia = String(req.body.licencia || "").trim();
  const numLicencia = String(req.body.num_licencia || "").trim();
  const permiso = String(req.body.permiso || "").trim();
  const numBebidas = String(req.body.num_bebidas || "").trim();
  const numPotenciales = Number.parseInt(req.body.num_potenciales, 10);
  const numMesas = Number.parseInt(req.body.num_mesas, 10);
  const tipoEstablecimiento = String(req.body.tipo_establecimiento || "").trim();
  const tipoCocina = String(req.body.tipo_cocina || "").trim();
  const checkboxes = RESTAURANTE_CHECKBOXES.map((field) => Number(req.body[field]) === 1 ? 1 : 0);
  if (!["Si", "No"].includes(licencia)) return res.status(400).json({ success: false, message: "Indica si cuentas con licencia" });
  if (licencia === "Si" && (!numLicencia || numLicencia.length > 40)) return res.status(400).json({ success: false, message: "Captura el número de licencia" });
  if (!["Si", "No"].includes(permiso)) return res.status(400).json({ success: false, message: "Indica si cuentas con permiso" });
  if (permiso === "Si" && (!numBebidas || numBebidas.length > 40)) return res.status(400).json({ success: false, message: "Captura el número del permiso de bebidas" });
  if (![numPotenciales, numMesas].every((value) => Number.isInteger(value) && value >= 0 && value <= 32767)) return res.status(400).json({ success: false, message: "La capacidad o número de mesas no es válido" });
  if (!RESTAURANTE_TIPOS.includes(tipoEstablecimiento)) return res.status(400).json({ success: false, message: "Selecciona un tipo de establecimiento válido" });
  if (!RESTAURANTE_COCINAS.includes(tipoCocina)) return res.status(400).json({ success: false, message: "Selecciona un tipo de cocina válido" });
  if (!checkboxes.slice(0, 4).some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos un horario de operación" });
  if (!checkboxes.slice(4).some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos una modalidad de servicio" });

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[business]] = await connection.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1 FOR UPDATE", [req.auth.clave]);
    if (!business || Number(business.giro) !== 5) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Servicios de alimentos y bebidas" });
    }
    const checkboxAssignments = RESTAURANTE_CHECKBOXES.map((field) => `\`${field}\` = ?`).join(", ");
    const [result] = await connection.execute(
      `UPDATE ret_frm_restaurantes SET licencia = ?, num_licencia = ?, permiso = ?, num_bebidas = ?,
              ${checkboxAssignments}, num_potenciales = ?, num_mesas = ?, tipo_establecimiento = ?, tipo_cocina = ?, porcentaje_registro = 100
       WHERE clave = ?`,
      [licencia, licencia === "Si" ? numLicencia : null, permiso, permiso === "Si" ? numBebidas : null,
        ...checkboxes, numPotenciales, numMesas, tipoEstablecimiento, tipoCocina, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de alimentos y bebidas" });
    }
    await connection.execute(
      "UPDATE ret_datos_generales SET concluido = 1, renovar = 0, autoclasificacion = ?, porcentaje_registro = 100 WHERE clave = ?",
      [tipoEstablecimiento, req.auth.clave],
    );
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de alimentos y bebidas guardado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally {
    if (connection) connection.release();
  }
});

const GOLF_CHECKBOXES = Object.freeze([
  "plano", "semiplano", "ondulado",
  "serv01", "serv02", "serv03", "serv04", "serv05", "serv06", "serv07", "serv08", "serv09",
  "tc01", "tc02", "tc03", "tc04", "tc05", "tc06",
]);

app.get("/api/form/golf", requireAuth, async (req, res, next) => {
  try {
    const [[row]] = await pool.execute(
      `SELECT g.turistico, g.hoyos, g.par, g.longitud, g.carrito, g.privado,
              g.plano, g.semiplano, g.ondulado, g.disenado, g.fairways, g.greens,
              g.serv01, g.serv02, g.serv03, g.serv04, g.serv05, g.serv06,
              g.serv07, g.serv08, g.serv09, g.tc01, g.tc02, g.tc03, g.tc04,
              g.tc05, g.tc06, g.otra_tc, g.porcentaje_registro
       FROM ret_frm_golf g JOIN ret_datos_generales d ON d.clave = g.clave
       WHERE g.clave = ? AND d.giro = 6 LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de campo de golf" });
    res.status(200).json({ success: true, data: row });
  } catch (error) {
    next(error);
  }
});

app.put("/api/form/golf", requireAuth, requireEditableUser, async (req, res, next) => {
  const turistico = String(req.body.turistico || "").trim();
  const carrito = String(req.body.carrito || "").trim();
  const privado = String(req.body.privado || "").trim();
  const hoyos = String(req.body.hoyos || "").trim();
  const par = String(req.body.par || "").trim();
  const longitud = String(req.body.longitud || "").trim();
  const disenado = String(req.body.disenado || "").trim();
  const fairways = String(req.body.fairways || "").trim();
  const greens = String(req.body.greens || "").trim();
  const otraTc = String(req.body.otra_tc || "").trim();
  const checkboxes = GOLF_CHECKBOXES.map((field) => Number(req.body[field]) === 1 ? 1 : 0);
  if (![turistico, carrito, privado].every((value) => ["Si", "No"].includes(value))) return res.status(400).json({ success: false, message: "Completa las opciones Sí/No del campo de golf" });
  if (!/^\d{1,3}$/.test(hoyos) || !/^\d{1,3}$/.test(par) || !/^\d{1,7}$/.test(longitud)) return res.status(400).json({ success: false, message: "Los hoyos, par o longitud no tienen un formato válido" });
  if (!disenado || disenado.length > 120 || !fairways || fairways.length > 120 || !greens || greens.length > 120) return res.status(400).json({ success: false, message: "Captura diseño, fairways y greens" });
  if (otraTc.length > 120) return res.status(400).json({ success: false, message: "El otro medio de pago no debe superar 120 caracteres" });
  if (!checkboxes.slice(0, 3).some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos un tipo de terreno" });

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[business]] = await connection.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1 FOR UPDATE", [req.auth.clave]);
    if (!business || Number(business.giro) !== 6) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Campos de golf" });
    }
    const checkboxAssignments = GOLF_CHECKBOXES.map((field) => `\`${field}\` = ?`).join(", ");
    const [result] = await connection.execute(
      `UPDATE ret_frm_golf SET turistico = ?, hoyos = ?, par = ?, longitud = ?, carrito = ?, privado = ?,
              ${checkboxAssignments}, disenado = ?, fairways = ?, greens = ?, otra_tc = ?, porcentaje_registro = 100
       WHERE clave = ?`,
      [turistico, hoyos, par, longitud, carrito, privado, ...checkboxes, disenado, fairways, greens, otraTc || null, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de campo de golf" });
    }
    await connection.execute("UPDATE ret_datos_generales SET concluido = 1, renovar = 0, porcentaje_registro = 100 WHERE clave = ?", [req.auth.clave]);
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de campo de golf guardado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally {
    if (connection) connection.release();
  }
});

const ARTE_TIPOS = Object.freeze(["tipo1", "tipo2", "tipo3", "tipo4"]);

app.get("/api/form/arte", requireAuth, async (req, res, next) => {
  try {
    const [[row]] = await pool.execute(
      `SELECT a.tipo1, a.tipo2, a.tipo3, a.tipo4, a.descripcion, a.operacion, a.porcentaje_registro
       FROM ret_frm_arte a JOIN ret_datos_generales d ON d.clave = a.clave
       WHERE a.clave = ? AND d.giro = 7 LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de arte popular" });
    res.status(200).json({ success: true, data: row });
  } catch (error) {
    next(error);
  }
});

app.put("/api/form/arte", requireAuth, requireEditableUser, async (req, res, next) => {
  const tipos = ARTE_TIPOS.map((field) => Number(req.body[field]) === 1 ? 1 : 0);
  const descripcion = String(req.body.descripcion || "").trim();
  const operacion = String(req.body.operacion || "").trim();
  if (!tipos.some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos un tipo de establecimiento" });
  if (!descripcion || descripcion.length > 5000) return res.status(400).json({ success: false, message: "Captura una descripción de hasta 5000 caracteres" });
  if (!["Temporal", "Permanentes"].includes(operacion)) return res.status(400).json({ success: false, message: "Selecciona una modalidad de operación válida" });

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[business]] = await connection.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1 FOR UPDATE", [req.auth.clave]);
    if (!business || Number(business.giro) !== 7) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Establecimientos de arte popular y productos" });
    }
    const [result] = await connection.execute(
      `UPDATE ret_frm_arte
       SET tipo1 = ?, tipo2 = ?, tipo3 = ?, tipo4 = ?, descripcion = ?, operacion = ?, porcentaje_registro = 100
       WHERE clave = ?`,
      [...tipos, descripcion, operacion, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de arte popular" });
    }
    await connection.execute("UPDATE ret_datos_generales SET concluido = 1, renovar = 0, porcentaje_registro = 100 WHERE clave = ?", [req.auth.clave]);
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de arte popular guardado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally {
    if (connection) connection.release();
  }
});

const ARRENDADORA_PERMISOS = Object.freeze(["perm1", "perm2", "perm3"]);
const ARRENDADORA_CARACTERISTICAS = Object.freeze(Array.from({ length: 14 }, (_, index) => `caract${index + 1}`));
const ARRENDADORA_MODALIDADES = Object.freeze(Array.from({ length: 5 }, (_, index) => `mod${String(index + 1).padStart(2, "0")}`));
const ARRENDADORA_SERVICIOS = Object.freeze(Array.from({ length: 12 }, (_, index) => `serv${String(index + 1).padStart(2, "0")}`));
const ARRENDADORA_PAGOS = Object.freeze(Array.from({ length: 6 }, (_, index) => `tc${String(index + 1).padStart(2, "0")}`));
const ARRENDADORA_CHECKBOXES = Object.freeze([...ARRENDADORA_PERMISOS, ...ARRENDADORA_CARACTERISTICAS, ...ARRENDADORA_MODALIDADES, ...ARRENDADORA_SERVICIOS, ...ARRENDADORA_PAGOS]);

app.get("/api/form/arrendadora", requireAuth, async (req, res, next) => {
  try {
    const checkboxColumns = ARRENDADORA_CHECKBOXES.map((field) => `a.\`${field}\``).join(", ");
    const [[row]] = await pool.query(
      `SELECT ${checkboxColumns}, a.novehiculos, a.tipovehiculos, a.capavehiculos, a.otra_tc, a.porcentaje_registro
       FROM ret_frm_arrendadora a JOIN ret_datos_generales d ON d.clave = a.clave
       WHERE a.clave = ? AND d.giro = 9 LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de arrendamiento de autos" });
    res.status(200).json({ success: true, data: row });
  } catch (error) {
    next(error);
  }
});

app.put("/api/form/arrendadora", requireAuth, requireEditableUser, async (req, res, next) => {
  const noVehiculos = String(req.body.novehiculos || "").trim();
  const tipoVehiculos = String(req.body.tipovehiculos || "").trim();
  const capaVehiculos = String(req.body.capavehiculos || "").trim();
  const otraTc = String(req.body.otra_tc || "").trim();
  const checkboxes = ARRENDADORA_CHECKBOXES.map((field) => Number(req.body[field]) === 1 ? 1 : 0);
  const offsetPermisos = ARRENDADORA_PERMISOS.length;
  const offsetCaracteristicas = offsetPermisos + ARRENDADORA_CARACTERISTICAS.length;
  const offsetModalidades = offsetCaracteristicas + ARRENDADORA_MODALIDADES.length;
  const offsetServicios = offsetModalidades + ARRENDADORA_SERVICIOS.length;
  if (!/^\d{1,9}$/.test(noVehiculos) || Number(noVehiculos) < 1) return res.status(400).json({ success: false, message: "Captura un número de unidades válido" });
  if (!tipoVehiculos || tipoVehiculos.length > 120 || !capaVehiculos || capaVehiculos.length > 120) return res.status(400).json({ success: false, message: "Captura el tipo y capacidad de las unidades" });
  if (otraTc.length > 120) return res.status(400).json({ success: false, message: "La otra forma de pago no debe superar 120 caracteres" });
  if (!checkboxes.slice(0, offsetPermisos).some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos un permiso" });
  if (!checkboxes.slice(offsetPermisos, offsetCaracteristicas).some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos una característica del servicio" });
  if (!checkboxes.slice(offsetCaracteristicas, offsetModalidades).some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos una modalidad de transporte" });
  if (!checkboxes.slice(offsetModalidades, offsetServicios).some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos un tipo de unidad o servicio" });
  if (!checkboxes.slice(offsetServicios).some(Boolean) && !otraTc) return res.status(400).json({ success: false, message: "Selecciona o captura al menos una forma de pago" });

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[business]] = await connection.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1 FOR UPDATE", [req.auth.clave]);
    if (!business || Number(business.giro) !== 9) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Arrendamiento de autos" });
    }
    const checkboxAssignments = ARRENDADORA_CHECKBOXES.map((field) => `\`${field}\` = ?`).join(", ");
    const [result] = await connection.execute(
      `UPDATE ret_frm_arrendadora SET ${checkboxAssignments}, novehiculos = ?, tipovehiculos = ?, capavehiculos = ?, otra_tc = ?, porcentaje_registro = 100 WHERE clave = ?`,
      [...checkboxes, noVehiculos, tipoVehiculos, capaVehiculos, otraTc || null, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de arrendamiento de autos" });
    }
    await connection.execute("UPDATE ret_datos_generales SET concluido = 1, renovar = 0, porcentaje_registro = 100 WHERE clave = ?", [req.auth.clave]);
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de arrendamiento de autos guardado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally {
    if (connection) connection.release();
  }
});

const PARQUES_SERVICIOS = Object.freeze(Array.from({ length: 35 }, (_, index) => `serv${String(index + 1).padStart(2, "0")}`));
const PARQUES_PAGOS = Object.freeze(Array.from({ length: 6 }, (_, index) => `tc${String(index + 1).padStart(2, "0")}`));
const PARQUES_CHECKBOXES = Object.freeze([...PARQUES_SERVICIOS, ...PARQUES_PAGOS]);

app.get("/api/form/parques", requireAuth, async (req, res, next) => {
  try {
    const checkboxColumns = PARQUES_CHECKBOXES.map((field) => `p.\`${field}\``).join(", ");
    const [[row]] = await pool.query(
      `SELECT ${checkboxColumns}, p.capacidad, p.otra_tc, p.porcentaje_registro
       FROM ret_frm_parques p JOIN ret_datos_generales d ON d.clave = p.clave
       WHERE p.clave = ? AND d.giro = 10 LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de espacios turísticos" });
    res.status(200).json({ success: true, data: row });
  } catch (error) {
    next(error);
  }
});

app.put("/api/form/parques", requireAuth, requireEditableUser, async (req, res, next) => {
  const capacidad = String(req.body.capacidad || "").trim();
  const otraTc = String(req.body.otra_tc || "").trim();
  const checkboxes = PARQUES_CHECKBOXES.map((field) => Number(req.body[field]) === 1 ? 1 : 0);
  if (!capacidad || capacidad.length > 10) return res.status(400).json({ success: false, message: "Captura una capacidad máxima de hasta 10 caracteres" });
  if (otraTc.length > 120) return res.status(400).json({ success: false, message: "La otra forma de pago no debe superar 120 caracteres" });
  if (!checkboxes.slice(0, PARQUES_SERVICIOS.length).some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos un servicio adicional" });
  if (!checkboxes.slice(PARQUES_SERVICIOS.length).some(Boolean) && !otraTc) return res.status(400).json({ success: false, message: "Selecciona o captura al menos una forma de pago" });

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[business]] = await connection.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1 FOR UPDATE", [req.auth.clave]);
    if (!business || Number(business.giro) !== 10) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Empresas operadoras de espacios turísticos" });
    }
    const checkboxAssignments = PARQUES_CHECKBOXES.map((field) => `\`${field}\` = ?`).join(", ");
    const [result] = await connection.execute(
      `UPDATE ret_frm_parques SET ${checkboxAssignments}, capacidad = ?, otra_tc = ?, porcentaje_registro = 100 WHERE clave = ?`,
      [...checkboxes, capacidad, otraTc || null, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de espacios turísticos" });
    }
    await connection.execute("UPDATE ret_datos_generales SET concluido = 1, renovar = 0, porcentaje_registro = 100 WHERE clave = ?", [req.auth.clave]);
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de espacios turísticos guardado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally {
    if (connection) connection.release();
  }
});

const AUX_TURISTICO_TURNOS = Object.freeze(["hora01", "hora02", "hora03", "hora04"]);

app.get("/api/form/auxturistico", requireAuth, async (req, res, next) => {
  try {
    const [[row]] = await pool.execute(
      `SELECT a.hora01, a.hora02, a.hora03, a.hora04, a.horario, a.porcentaje_registro
       FROM ret_frm_auxturistico a JOIN ret_datos_generales d ON d.clave = a.clave
       WHERE a.clave = ? AND d.giro = 11 LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de operador turístico" });
    res.status(200).json({ success: true, data: row });
  } catch (error) {
    next(error);
  }
});

app.put("/api/form/auxturistico", requireAuth, requireEditableUser, async (req, res, next) => {
  const turnos = AUX_TURISTICO_TURNOS.map((field) => Number(req.body[field]) === 1 ? 1 : 0);
  const horario = String(req.body.horario || "").trim();
  if (!turnos.some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos un turno de operación" });
  if (!horario || horario.length > 120) return res.status(400).json({ success: false, message: "Captura un horario de hasta 120 caracteres" });

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[business]] = await connection.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1 FOR UPDATE", [req.auth.clave]);
    if (!business || Number(business.giro) !== 11) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Operador turístico" });
    }
    const [result] = await connection.execute(
      `UPDATE ret_frm_auxturistico
       SET hora01 = ?, hora02 = ?, hora03 = ?, hora04 = ?, horario = ?, porcentaje_registro = 100
       WHERE clave = ?`,
      [...turnos, horario, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de operador turístico" });
    }
    await connection.execute("UPDATE ret_datos_generales SET concluido = 1, renovar = 0, porcentaje_registro = 100 WHERE clave = ?", [req.auth.clave]);
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de operador turístico guardado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally {
    if (connection) connection.release();
  }
});

const BALNEARIOS_HORARIOS = Object.freeze(["hor_mat", "hor_vesp", "hor_diur"]);
const BALNEARIOS_SERVICIOS = Object.freeze(Array.from({ length: 36 }, (_, index) => `serv${String(index + 1).padStart(2, "0")}`));
const BALNEARIOS_PAGOS = Object.freeze(Array.from({ length: 6 }, (_, index) => `tc${String(index + 1).padStart(2, "0")}`));
const BALNEARIOS_CHECKBOXES = Object.freeze([...BALNEARIOS_HORARIOS, ...BALNEARIOS_SERVICIOS, ...BALNEARIOS_PAGOS]);

app.get("/api/form/balnearios", requireAuth, async (req, res, next) => {
  try {
    const checkboxColumns = BALNEARIOS_CHECKBOXES.map((field) => `b.\`${field}\``).join(", ");
    const [[row]] = await pool.query(
      `SELECT ${checkboxColumns}, b.capacidad, b.alberca, b.chapoteadero, b.tobogan,
              b.estacionamiento, b.apertura, b.material, b.medios, b.serv_otro,
              b.otra_tc, b.porcentaje_registro
       FROM ret_frm_balnearios b JOIN ret_datos_generales d ON d.clave = b.clave
       WHERE b.clave = ? AND d.giro = 12 LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de balnearios y parques acuáticos" });
    res.status(200).json({ success: true, data: row });
  } catch (error) {
    next(error);
  }
});

app.put("/api/form/balnearios", requireAuth, requireEditableUser, async (req, res, next) => {
  const checkboxValues = BALNEARIOS_CHECKBOXES.map((field) => Number(req.body[field]) === 1 ? 1 : 0);
  const shortNumber = (field) => String(req.body[field] ?? "").trim();
  const capacidad = shortNumber("capacidad");
  const alberca = shortNumber("alberca");
  const chapoteadero = shortNumber("chapoteadero");
  const tobogan = shortNumber("tobogan");
  const estacionamiento = shortNumber("estacionamiento");
  const apertura = String(req.body.apertura || "").trim();
  const material = String(req.body.material || "").trim();
  const medios = String(req.body.medios || "").trim();
  const servOtro = String(req.body.serv_otro || "").trim();
  const otraTc = String(req.body.otra_tc || "").trim();
  const numericFields = [capacidad, alberca, chapoteadero, tobogan, estacionamiento];
  if (numericFields.some((value) => !/^\d{1,10}$/.test(value))) return res.status(400).json({ success: false, message: "Captura cantidades válidas de hasta 10 dígitos" });
  if (!apertura || apertura.length > 15) return res.status(400).json({ success: false, message: "Captura la apertura al público en hasta 15 caracteres" });
  if (!material || material.length > 5000 || !medios || medios.length > 5000) return res.status(400).json({ success: false, message: "Describe el material promocional y los medios de publicidad" });
  if (servOtro.length > 5000) return res.status(400).json({ success: false, message: "Otros servicios no debe superar 5000 caracteres" });
  if (otraTc.length > 120) return res.status(400).json({ success: false, message: "La otra forma de pago no debe superar 120 caracteres" });
  const serviceOffset = BALNEARIOS_HORARIOS.length;
  const paymentOffset = serviceOffset + BALNEARIOS_SERVICIOS.length;
  if (!checkboxValues.slice(0, serviceOffset).some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos un horario" });
  if (!checkboxValues.slice(serviceOffset, paymentOffset).some(Boolean) && !servOtro) return res.status(400).json({ success: false, message: "Selecciona o captura al menos un servicio" });
  if (!checkboxValues.slice(paymentOffset).some(Boolean) && !otraTc) return res.status(400).json({ success: false, message: "Selecciona o captura al menos una forma de pago" });

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[business]] = await connection.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1 FOR UPDATE", [req.auth.clave]);
    if (!business || Number(business.giro) !== 12) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Balnearios y/o Parques Acuáticos" });
    }
    const checkboxAssignments = BALNEARIOS_CHECKBOXES.map((field) => `\`${field}\` = ?`).join(", ");
    const [result] = await connection.execute(
      `UPDATE ret_frm_balnearios SET ${checkboxAssignments}, capacidad = ?, alberca = ?, chapoteadero = ?,
       tobogan = ?, estacionamiento = ?, apertura = ?, material = ?, medios = ?, serv_otro = ?,
       otra_tc = ?, porcentaje_registro = 100 WHERE clave = ?`,
      [...checkboxValues, capacidad, alberca, chapoteadero, tobogan, estacionamiento, apertura,
        material, medios, servOtro || null, otraTc || null, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de balnearios y parques acuáticos" });
    }
    await connection.execute("UPDATE ret_datos_generales SET concluido = 1, renovar = 0, porcentaje_registro = 100 WHERE clave = ?", [req.auth.clave]);
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de balnearios y parques acuáticos guardado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally {
    if (connection) connection.release();
  }
});

const CAPACITACION_SERVICIOS = Object.freeze(Array.from({ length: 16 }, (_, index) => `serv${String(index + 1).padStart(2, "0")}`));
const CAPACITACION_PAGOS = Object.freeze(Array.from({ length: 6 }, (_, index) => `tc${String(index + 1).padStart(2, "0")}`));
const CAPACITACION_CHECKBOXES = Object.freeze([...CAPACITACION_SERVICIOS, ...CAPACITACION_PAGOS]);

app.get("/api/form/capacitacion", requireAuth, async (req, res, next) => {
  try {
    const checkboxColumns = CAPACITACION_CHECKBOXES.map((field) => `c.\`${field}\``).join(", ");
    const [[row]] = await pool.query(
      `SELECT ${checkboxColumns}, c.horario, c.asociaciones, c.certificaciones, c.matricula,
              c.nopersonas, c.otra_tc, c.porcentaje_registro
       FROM ret_frm_capacitacion c JOIN ret_datos_generales d ON d.clave = c.clave
       WHERE c.clave = ? AND d.giro = 13 LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de capacitación turística" });
    res.status(200).json({ success: true, data: row });
  } catch (error) {
    next(error);
  }
});

app.put("/api/form/capacitacion", requireAuth, requireEditableUser, async (req, res, next) => {
  const checkboxValues = CAPACITACION_CHECKBOXES.map((field) => Number(req.body[field]) === 1 ? 1 : 0);
  const horario = String(req.body.horario || "").trim();
  const asociaciones = String(req.body.asociaciones || "").trim();
  const certificaciones = String(req.body.certificaciones || "").trim();
  const matricula = String(req.body.matricula || "").trim();
  const noPersonas = String(req.body.nopersonas ?? "").trim();
  const otraTc = String(req.body.otra_tc || "").trim();
  if (!horario || horario.length > 120) return res.status(400).json({ success: false, message: "Captura un horario de servicio de hasta 120 caracteres" });
  if (!asociaciones || asociaciones.length > 5000 || !certificaciones || certificaciones.length > 5000 || !matricula || matricula.length > 5000) {
    return res.status(400).json({ success: false, message: "Completa asociaciones, certificaciones y matrícula" });
  }
  if (!/^\d{1,10}$/.test(noPersonas)) return res.status(400).json({ success: false, message: "Captura un número válido de personas capacitadoras" });
  if (otraTc.length > 120) return res.status(400).json({ success: false, message: "La otra forma de pago no debe superar 120 caracteres" });
  if (!checkboxValues.slice(0, CAPACITACION_SERVICIOS.length).some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos un registro, modalidad o servicio" });
  if (!checkboxValues.slice(CAPACITACION_SERVICIOS.length).some(Boolean) && !otraTc) return res.status(400).json({ success: false, message: "Selecciona o captura al menos una forma de pago" });

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[business]] = await connection.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1 FOR UPDATE", [req.auth.clave]);
    if (!business || Number(business.giro) !== 13) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Capacitación Turística" });
    }
    const checkboxAssignments = CAPACITACION_CHECKBOXES.map((field) => `\`${field}\` = ?`).join(", ");
    const [result] = await connection.execute(
      `UPDATE ret_frm_capacitacion SET ${checkboxAssignments}, horario = ?, asociaciones = ?, certificaciones = ?,
       matricula = ?, nopersonas = ?, otra_tc = ?, porcentaje_registro = 100 WHERE clave = ?`,
      [...checkboxValues, horario, asociaciones, certificaciones, matricula, noPersonas, otraTc || null, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de capacitación turística" });
    }
    await connection.execute("UPDATE ret_datos_generales SET concluido = 1, renovar = 0, porcentaje_registro = 100 WHERE clave = ?", [req.auth.clave]);
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de capacitación turística guardado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally {
    if (connection) connection.release();
  }
});

const DEPORTE_MODALIDADES = Object.freeze(["pesca", "rancho", "deporte", "recreacion"]);
const DEPORTE_SERVICIOS = Object.freeze(Array.from({ length: 46 }, (_, index) => `serv${String(index + 1).padStart(2, "0")}`));
const DEPORTE_CAZA = Object.freeze(Array.from({ length: 86 }, (_, index) => `caza${String(index + 1).padStart(2, "0")}`));
const DEPORTE_PAGOS = Object.freeze(Array.from({ length: 6 }, (_, index) => `tc${String(index + 1).padStart(2, "0")}`));
const DEPORTE_CHECKBOXES = Object.freeze([...DEPORTE_MODALIDADES, ...DEPORTE_SERVICIOS, ...DEPORTE_CAZA, ...DEPORTE_PAGOS]);

app.get("/api/form/deporte", requireAuth, async (req, res, next) => {
  try {
    const checkboxColumns = DEPORTE_CHECKBOXES.map((field) => `f.\`${field}\``).join(", ");
    const [[row]] = await pool.query(
      `SELECT ${checkboxColumns}, f.detalle, f.superficie, f.nopersonas, f.otrostxt,
              f.otra_tc, f.porcentaje_registro
       FROM ret_frm_deporte f JOIN ret_datos_generales d ON d.clave = f.clave
       WHERE f.clave = ? AND d.giro = 14 LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de deporte y recreación" });
    res.status(200).json({ success: true, data: row });
  } catch (error) { next(error); }
});

app.put("/api/form/deporte", requireAuth, requireEditableUser, async (req, res, next) => {
  const checkboxValues = DEPORTE_CHECKBOXES.map((field) => Number(req.body[field]) === 1 ? 1 : 0);
  const detalle = String(req.body.detalle || "").trim();
  const superficie = String(req.body.superficie || "").trim();
  const noPersonas = String(req.body.nopersonas ?? "").trim();
  const otros = String(req.body.otrostxt || "").trim();
  const otraTc = String(req.body.otra_tc || "").trim();
  if (!detalle || detalle.length > 5000) return res.status(400).json({ success: false, message: "Detalla la actividad en hasta 5000 caracteres" });
  if (!/^\d{1,10}(?:\.\d{1,2})?$/.test(superficie)) return res.status(400).json({ success: false, message: "Captura una superficie válida" });
  if (!/^\d{1,10}$/.test(noPersonas)) return res.status(400).json({ success: false, message: "Captura un número válido de personas capacitadoras" });
  if (otros.length > 5000 || otraTc.length > 120) return res.status(400).json({ success: false, message: "Revisa la longitud de otros servicios y otra forma de pago" });
  const servicesOffset = DEPORTE_MODALIDADES.length;
  const huntingOffset = servicesOffset + DEPORTE_SERVICIOS.length;
  const paymentsOffset = huntingOffset + DEPORTE_CAZA.length;
  if (!checkboxValues.slice(0, servicesOffset).some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos una modalidad de actividad" });
  if (!checkboxValues.slice(servicesOffset, huntingOffset).some(Boolean) && !otros) return res.status(400).json({ success: false, message: "Selecciona o captura al menos un servicio" });
  if (!checkboxValues.slice(paymentsOffset).some(Boolean) && !otraTc) return res.status(400).json({ success: false, message: "Selecciona o captura al menos una forma de pago" });

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[business]] = await connection.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1 FOR UPDATE", [req.auth.clave]);
    if (!business || Number(business.giro) !== 14) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Deporte y Recreación" });
    }
    const checkboxAssignments = DEPORTE_CHECKBOXES.map((field) => `\`${field}\` = ?`).join(", ");
    const [result] = await connection.execute(
      `UPDATE ret_frm_deporte SET ${checkboxAssignments}, detalle = ?, superficie = ?, nopersonas = ?,
       otrostxt = ?, otra_tc = ?, porcentaje_registro = 100 WHERE clave = ?`,
      [...checkboxValues, detalle, superficie, noPersonas, otros || null, otraTc || null, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de deporte y recreación" });
    }
    await connection.execute("UPDATE ret_datos_generales SET concluido = 1, renovar = 0, porcentaje_registro = 100 WHERE clave = ?", [req.auth.clave]);
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de deporte y recreación guardado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally { if (connection) connection.release(); }
});

const SPA_SERVICIOS = Object.freeze(Array.from({ length: 41 }, (_, index) => `serv${String(index + 1).padStart(2, "0")}`));
const SPA_PAGOS = Object.freeze(Array.from({ length: 6 }, (_, index) => `tc${String(index + 1).padStart(2, "0")}`));
const SPA_CHECKBOXES = Object.freeze([...SPA_SERVICIOS, ...SPA_PAGOS]);

app.get("/api/form/spa", requireAuth, async (req, res, next) => {
  try {
    const checkboxColumns = SPA_CHECKBOXES.map((field) => `s.\`${field}\``).join(", ");
    const [[row]] = await pool.query(
      `SELECT ${checkboxColumns}, s.horario, s.serv_otro, s.otra_tc, s.porcentaje_registro
       FROM ret_frm_spa s JOIN ret_datos_generales d ON d.clave = s.clave
       WHERE s.clave = ? AND d.giro = 15 LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de SPA" });
    res.status(200).json({ success: true, data: row });
  } catch (error) { next(error); }
});

app.put("/api/form/spa", requireAuth, requireEditableUser, async (req, res, next) => {
  const checkboxValues = SPA_CHECKBOXES.map((field) => Number(req.body[field]) === 1 ? 1 : 0);
  const horario = String(req.body.horario || "").trim();
  const servOtro = String(req.body.serv_otro || "").trim();
  const otraTc = String(req.body.otra_tc || "").trim();
  if (!horario || horario.length > 120) return res.status(400).json({ success: false, message: "Captura un horario de servicio de hasta 120 caracteres" });
  if (servOtro.length > 5000) return res.status(400).json({ success: false, message: "Otros servicios no debe superar 5000 caracteres" });
  if (otraTc.length > 120) return res.status(400).json({ success: false, message: "La otra forma de pago no debe superar 120 caracteres" });
  if (!checkboxValues.slice(0, SPA_SERVICIOS.length).some(Boolean) && !servOtro) return res.status(400).json({ success: false, message: "Selecciona o captura al menos un servicio" });
  if (!checkboxValues.slice(SPA_SERVICIOS.length).some(Boolean) && !otraTc) return res.status(400).json({ success: false, message: "Selecciona o captura al menos una forma de pago" });

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[business]] = await connection.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1 FOR UPDATE", [req.auth.clave]);
    if (!business || Number(business.giro) !== 15) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Centros de Bienestar" });
    }
    const checkboxAssignments = SPA_CHECKBOXES.map((field) => `\`${field}\` = ?`).join(", ");
    const [result] = await connection.execute(
      `UPDATE ret_frm_spa SET ${checkboxAssignments}, horario = ?, serv_otro = ?, otra_tc = ?, porcentaje_registro = 100 WHERE clave = ?`,
      [...checkboxValues, horario, servOtro || null, otraTc || null, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de SPA" });
    }
    await connection.execute("UPDATE ret_datos_generales SET concluido = 1, renovar = 0, porcentaje_registro = 100 WHERE clave = ?", [req.auth.clave]);
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de SPA guardado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally { if (connection) connection.release(); }
});

const RECINTO_MODALIDADES = Object.freeze(["Centros de Congresos y Exposiciones", "Congresos y Exposiciones en Hotel"]);
const RECINTO_SERVICIOS = Object.freeze(Array.from({ length: 35 }, (_, index) => `serv${String(index + 1).padStart(2, "0")}`));
const RECINTO_PAGOS = Object.freeze(Array.from({ length: 6 }, (_, index) => `tc${String(index + 1).padStart(2, "0")}`));
const RECINTO_CHECKBOXES = Object.freeze([...RECINTO_SERVICIOS, ...RECINTO_PAGOS]);

app.get("/api/form/recinto", requireAuth, async (req, res, next) => {
  try {
    const checkboxColumns = RECINTO_CHECKBOXES.map((field) => `r.\`${field}\``).join(", ");
    const [[row]] = await pool.query(
      `SELECT ${checkboxColumns}, r.horario, r.modalidad, r.otra_tc, r.porcentaje_registro
       FROM ret_frm_recinto r JOIN ret_datos_generales d ON d.clave = r.clave
       WHERE r.clave = ? AND d.giro = 16 LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de recintos y salones para eventos" });
    res.status(200).json({ success: true, data: row });
  } catch (error) { next(error); }
});

app.put("/api/form/recinto", requireAuth, requireEditableUser, async (req, res, next) => {
  const checkboxValues = RECINTO_CHECKBOXES.map((field) => Number(req.body[field]) === 1 ? 1 : 0);
  const horario = String(req.body.horario || "").trim();
  const modalidad = String(req.body.modalidad || "").trim();
  const otraTc = String(req.body.otra_tc || "").trim();
  if (!horario || horario.length > 120) return res.status(400).json({ success: false, message: "Captura un horario de servicio de hasta 120 caracteres" });
  if (!RECINTO_MODALIDADES.includes(modalidad)) return res.status(400).json({ success: false, message: "Selecciona una modalidad válida" });
  if (otraTc.length > 120) return res.status(400).json({ success: false, message: "La otra forma de pago no debe superar 120 caracteres" });
  if (!checkboxValues.slice(0, RECINTO_SERVICIOS.length).some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos un servicio" });
  if (!checkboxValues.slice(RECINTO_SERVICIOS.length).some(Boolean) && !otraTc) return res.status(400).json({ success: false, message: "Selecciona o captura al menos una forma de pago" });

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[business]] = await connection.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1 FOR UPDATE", [req.auth.clave]);
    if (!business || Number(business.giro) !== 16) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Recintos, Auditorios, Conservatorios y Salones para eventos" });
    }
    const checkboxAssignments = RECINTO_CHECKBOXES.map((field) => `\`${field}\` = ?`).join(", ");
    const [result] = await connection.execute(
      `UPDATE ret_frm_recinto SET ${checkboxAssignments}, horario = ?, modalidad = ?, otra_tc = ?, porcentaje_registro = 100 WHERE clave = ?`,
      [...checkboxValues, horario, modalidad, otraTc || null, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de recintos y salones para eventos" });
    }
    await connection.execute("UPDATE ret_datos_generales SET concluido = 1, renovar = 0, porcentaje_registro = 100 WHERE clave = ?", [req.auth.clave]);
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de recintos y salones para eventos guardado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally { if (connection) connection.release(); }
});

const DIGITAL_PLATAFORMAS = Object.freeze(["airbnb", "kayak", "booking", "tripadvisor", "trivago", "otrap"]);
const DIGITAL_HABITACION = Object.freeze(["cocineta", "tv", "cajafuerte", "cocinetaparcial", "cable", "jacuzzi", "aireacondicionado", "telefono", "aguacaliente", "ventilador", "minibar"]);
const DIGITAL_COMUNES = Object.freeze(["cafeteria", "bar", "acceso", "restaurante", "boutique", "agencia", "cocinaindustrial", "regalo", "spa", "banquete", "tabaqueria", "room", "salon", "internet", "floreria", "alberca", "sala", "arrendadora", "chapoteadero", "gimnasio", "golf", "area", "lavanderia", "tenis", "juego", "tintoreria", "ejecutivo", "actividad", "elevador", "estacionamiento"]);
const DIGITAL_CERTIFICACIONES = Object.freeze(["h", "m", "tesoros", "iso", "puntolimpio", "anfitrion", "estandares", "otro"]);
const DIGITAL_CHECKBOXES = Object.freeze([...DIGITAL_PLATAFORMAS, ...DIGITAL_HABITACION, ...DIGITAL_COMUNES, ...DIGITAL_CERTIFICACIONES]);

app.get("/api/form/hospedaje-digital", requireAuth, async (req, res, next) => {
  try {
    const checkboxColumns = DIGITAL_CHECKBOXES.map((field) => `h.\`${field}\``).join(", ");
    const [[row]] = await pool.query(
      `SELECT ${checkboxColumns}, h.categoria, h.establecimiento, h.cuartos, h.pisos, h.otradigital,
              h.otracertificacion, h.nocajon, h.tipocajon, h.seguro, h.aseguradora, h.unidad,
              h.porcentaje_registro
       FROM \`ret_frm_hospedaje-digitales\` h JOIN ret_datos_generales d ON d.clave = h.clave
       WHERE h.clave = ? AND d.giro = 17 LIMIT 1`,
      [req.auth.clave],
    );
    if (!row) return res.status(404).json({ success: false, message: "No se encontró el formulario de hospedaje digital" });
    res.status(200).json({ success: true, data: row });
  } catch (error) { next(error); }
});

app.put("/api/form/hospedaje-digital", requireAuth, requireEditableUser, async (req, res, next) => {
  const checkboxValues = DIGITAL_CHECKBOXES.map((field) => Number(req.body[field]) === 1 ? 1 : 0);
  const categoria = Number.parseInt(req.body.categoria, 10);
  const establecimiento = String(req.body.establecimiento || "").trim();
  const cuartos = Number.parseInt(req.body.cuartos, 10);
  const camas = Number.parseInt(req.body.pisos, 10);
  const otraDigital = String(req.body.otradigital || "").trim();
  const otraCertificacion = String(req.body.otracertificacion || "").trim();
  const noCajon = Number.parseInt(req.body.nocajon, 10);
  const tipoCajon = String(req.body.tipocajon || "").trim();
  const seguro = Number.parseInt(req.body.seguro, 10);
  const aseguradora = String(req.body.aseguradora || "").trim();
  const unidad = Number.parseInt(req.body.unidad, 10);
  if (![1, 2, 3].includes(categoria)) return res.status(400).json({ success: false, message: "Selecciona un tipo de alojamiento válido" });
  if (!establecimiento || establecimiento.length > 50) return res.status(400).json({ success: false, message: "Captura el alojamiento que se ofrece" });
  if (!Number.isInteger(cuartos) || cuartos < 1 || cuartos > 999 || !Number.isInteger(camas) || camas < 1 || camas > 99) return res.status(400).json({ success: false, message: "Captura cantidades válidas de habitaciones y camas" });
  if (!checkboxValues.slice(0, DIGITAL_PLATAFORMAS.length).some(Boolean)) return res.status(400).json({ success: false, message: "Selecciona al menos una plataforma digital" });
  if (otraDigital.length > 50 || otraCertificacion.length > 50) return res.status(400).json({ success: false, message: "Los campos de otra plataforma o certificación no deben superar 50 caracteres" });
  if (!Number.isInteger(noCajon) || noCajon < 0 || noCajon > 9999) return res.status(400).json({ success: false, message: "Captura un número válido de cajones" });
  if (!["Interno", "Externo"].includes(tipoCajon) || ![0, 1].includes(seguro) || ![0, 1].includes(unidad)) return res.status(400).json({ success: false, message: "Revisa la información de estacionamiento, seguro y paraderos" });
  if (seguro === 1 && (!aseguradora || aseguradora.length > 50)) return res.status(400).json({ success: false, message: "Captura la aseguradora" });

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [[business]] = await connection.execute("SELECT giro FROM ret_datos_generales WHERE clave = ? LIMIT 1 FOR UPDATE", [req.auth.clave]);
    if (!business || Number(business.giro) !== 17) {
      await connection.rollback();
      return res.status(403).json({ success: false, message: "Este formulario corresponde únicamente al giro Hospedaje a través de Plataformas Digitales" });
    }
    const checkboxAssignments = DIGITAL_CHECKBOXES.map((field) => `\`${field}\` = ?`).join(", ");
    const [result] = await connection.execute(
      `UPDATE \`ret_frm_hospedaje-digitales\` SET ${checkboxAssignments}, categoria = ?, establecimiento = ?,
       cuartos = ?, pisos = ?, otradigital = ?, otracertificacion = ?, nocajon = ?, tipocajon = ?,
       seguro = ?, aseguradora = ?, unidad = ?, porcentaje_registro = 100 WHERE clave = ?`,
      [...checkboxValues, categoria, establecimiento, cuartos, camas, otraDigital || null, otraCertificacion || null,
        noCajon, tipoCajon, seguro, seguro === 1 ? aseguradora : null, unidad, req.auth.clave],
    );
    if (!result.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ success: false, message: "No se encontró el formulario de hospedaje digital" });
    }
    await connection.execute("UPDATE ret_datos_generales SET concluido = 1, renovar = 0, porcentaje_registro = 100 WHERE clave = ?", [req.auth.clave]);
    await connection.execute("UPDATE ret_usr SET porcentaje_registro = 100 WHERE id_usr = ?", [req.auth.sub]);
    await connection.commit();
    res.status(200).json({ success: true, message: "Formulario de hospedaje digital guardado correctamente" });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally { if (connection) connection.release(); }
});

const publicDirectoryCondition = (alias = "d") => `(
  COALESCE(${alias}.visible, 0) = 1
  AND COALESCE(${alias}.aprobado, 0) = 1
  AND COALESCE(${alias}.renovar, 0) = 0
  AND COALESCE(
    (SELECT MAX(u.fecha_renovacion) FROM ret_usr u WHERE u.id = ${alias}.clave),
    ${alias}.fecha_registro
  ) IS NOT NULL
  AND DATEDIFF(CURRENT_DATE(), DATE(COALESCE(
    (SELECT MAX(u.fecha_renovacion) FROM ret_usr u WHERE u.id = ${alias}.clave),
    ${alias}.fecha_registro
  ))) <= 1095
)`;

app.get("/api/giros", async (req, res, next) => {
  try {
    const directoryOnly = String(req.query.directorio || "") === "1";
    const [rows] = await pool.query(directoryOnly
      ? `SELECT g.id_giro, g.giro, g.resumen
         FROM ret_giro g
         WHERE g.estatus = 1
           AND EXISTS (
             SELECT 1 FROM ret_datos_generales d
             WHERE d.giro = g.id_giro AND ${publicDirectoryCondition("d")}
           )
         ORDER BY g.id_giro`
      : "SELECT id_giro, giro, resumen FROM ret_giro WHERE estatus = 1 ORDER BY id_giro");
    res.status(200).json({
      success: true,
      data: rows.map((row) => ({
        ...row,
        giro: decodeLegacyHtmlEntities(row.giro),
        resumen: decodeLegacyHtmlEntities(row.resumen),
      })),
    });
  } catch (error) {
    next(error);
  }
});

app.get("/api/municipios", async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      "SELECT id_municipio, municipio FROM ret_municipio ORDER BY municipio",
    );
    res.status(200).json({ success: true, data: rows });
  } catch (error) {
    next(error);
  }
});

const attachOptionalAuth = (req, res, next) => {
  const token = req.cookies[SESSION_COOKIE];
  const secret = getJwtSecret();
  if (token && secret) {
    try {
      req.auth = jwt.verify(token, secret, { algorithms: ["HS256"], issuer: "ret-api", audience: "ret-web" });
      return next();
    } catch {
      res.clearCookie(SESSION_COOKIE, { path: "/" });
    }
  }
  next();
};

const GIRO_TABLES = Object.freeze({
  1: "ret_frm_hospedaje",
  2: "ret_frm_agencia",
  3: "ret_frm_guia",
  4: "ret_frm_promotores",
  5: "ret_frm_restaurantes",
  6: "ret_frm_golf",
  7: "ret_frm_arte",
  8: "ret_frm_educativas",
  9: "ret_frm_arrendadora",
  10: "ret_frm_parques",
  11: "ret_frm_auxturistico",
  12: "ret_frm_balnearios",
  13: "ret_frm_capacitacion",
  14: "ret_frm_deporte",
  15: "ret_frm_spa",
  16: "ret_frm_recinto",
  17: "ret_frm_hospedaje-digitales",
  18: "ret_frm_etr",
  19: "ret_frm_intercambio",
});

const getMexicoDateParts = () => {
  const parts = Object.fromEntries(
    new Intl.DateTimeFormat("en-CA", {
      timeZone: "America/Mexico_City",
      year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit",
      hourCycle: "h23",
    }).formatToParts(new Date()).map(({ type, value }) => [type, value]),
  );
  const date = `${parts.year}-${parts.month}-${parts.day}`;
  return { date, dateTime: `${date} ${parts.hour}:${parts.minute}:${parts.second}` };
};

const generatePassword = () => {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@$%";
  return Array.from({ length: 12 }, () => alphabet[crypto.randomInt(alphabet.length)]).join("");
};

app.post("/api/registro", registrationLimiter, attachOptionalAuth, async (req, res, next) => {
  let rfc = String(req.body.rfc || "").trim().toUpperCase();
  const giro = Number.parseInt(req.body.giro, 10);
  const municipio = Number.parseInt(req.body.municipio, 10);
  const nombreComercial = String(req.body.nombre_completo || req.body.nombre_comercial || "").trim();
  const fechaInicio = String(req.body.fecha_inicio_operacion || req.body.fecha_inicio || "").trim();
  let correo = String(req.body.correo || req.body.email || "").trim().toLowerCase();
  const correoConfirmacion = String(req.body.correo_confirmacion || req.body.email_confirmation || "").trim().toLowerCase();
  const privacidad = req.body.privacidad === true || req.body.privacidad === 1 || req.body.privacidad === "1";

  if (!req.auth && !/^[A-ZÑ&]{3,4}\d{6}[A-Z0-9]{3}$/.test(rfc)) {
    return res.status(400).json({ success: false, message: "El RFC no tiene un formato válido" });
  }
  if (!GIRO_TABLES[giro] || !Number.isInteger(municipio) || municipio < 1) {
    return res.status(400).json({ success: false, message: "El giro o municipio no es válido" });
  }
  if (!nombreComercial || nombreComercial.length > 200) {
    return res.status(400).json({ success: false, message: "El nombre comercial es obligatorio" });
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(fechaInicio) || Number.isNaN(Date.parse(`${fechaInicio}T00:00:00`))) {
    return res.status(400).json({ success: false, message: "La fecha de inicio no es válida" });
  }
  if (!req.auth && (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(correo) || correo.length > 50 || correo !== correoConfirmacion)) {
    return res.status(400).json({ success: false, message: "Los correos no son válidos o no coinciden" });
  }
  if (!privacidad) {
    return res.status(400).json({ success: false, message: "Debes aceptar el aviso de privacidad" });
  }

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();

    let inheritedPasswordHash = null;
    let inheritedProfile = 3;
    if (req.auth) {
      const [[owner]] = await connection.execute(
        `SELECT u.email, u.pass, u.id_perfil, d.info_rfc
         FROM ret_usr u
         JOIN ret_datos_generales d ON d.clave = u.id
         WHERE u.id_usr = ? AND u.id = ? AND u.activo = 1 LIMIT 1 FOR UPDATE`,
        [req.auth.sub, req.auth.clave],
      );
      if (!owner) {
        await connection.rollback();
        return res.status(401).json({ success: false, message: "La sesión ya no es válida" });
      }
      correo = String(owner.email || "").trim().toLowerCase();
      rfc = String(owner.info_rfc || "").trim().toUpperCase();
      inheritedPasswordHash = owner.pass;
      inheritedProfile = owner.id_perfil;
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(correo) || correo.length > 150 || !inheritedPasswordHash) {
        await connection.rollback();
        return res.status(400).json({ success: false, message: "La cuenta actual no tiene un correo o acceso válido" });
      }
      if (!/^[A-ZÑ&]{3,4}\d{6}[A-Z0-9]{3}$/.test(rfc)) {
        await connection.rollback();
        return res.status(400).json({ success: false, message: "El registro actual no tiene un RFC válido para crear otro establecimiento" });
      }
    }

    const [[municipioRow]] = await connection.execute(
      "SELECT id_municipio FROM ret_municipio WHERE id_municipio = ? LIMIT 1",
      [municipio],
    );
    if (!municipioRow) {
      await connection.rollback();
      return res.status(400).json({ success: false, message: "El municipio seleccionado no existe" });
    }

    if (!req.auth) {
      const [[existingRfc]] = await connection.execute(
        "SELECT id_pts FROM ret_datos_generales WHERE info_rfc = ? LIMIT 1",
        [rfc],
      );
      if (existingRfc) {
        await connection.rollback();
        return res.status(409).json({ success: false, message: "El RFC ya se encuentra registrado" });
      }
    }

    const { date, dateTime } = getMexicoDateParts();
    const ipVisitante = String(req.ip || req.socket.remoteAddress || "").replace(/^::ffff:/, "").slice(0, 50);
    const [generalResult] = await connection.execute(
      `INSERT INTO ret_datos_generales
        (giro, municipio, nombre_comercial, info_rfc, correo, privacidad, ip_visitante, fecha, fecha_registro, fecha_inicio_operacion, porcentaje_registro, visible)
       VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, 10, 1)`,
      [giro, municipio, nombreComercial, rfc, correo, ipVisitante, date, dateTime, `${fechaInicio} 00:00:00`],
    );

    const idPts = generalResult.insertId;
    const clave = `RET${String(giro).padStart(2, "0")}${String(municipio).padStart(2, "0")}${String(idPts).padStart(4, "0")}`;
    await connection.execute("UPDATE ret_datos_generales SET clave = ? WHERE id_pts = ?", [clave, idPts]);
    await connection.execute("INSERT INTO ret_frm_tecnicos (clave) VALUES (?)", [clave]);
    await connection.execute("INSERT INTO ret_archivo_legal (clave) VALUES (?)", [clave]);

    const giroTable = GIRO_TABLES[giro];
    if (giro === 19) {
      await connection.query("INSERT INTO ?? (clave, nivel) VALUES (?, ?)", [giroTable, clave, "Pendiente"]);
    } else {
      await connection.query("INSERT INTO ?? (clave) VALUES (?)", [giroTable, clave]);
    }

    const temporaryPassword = req.auth ? null : generatePassword();
    const passwordHash = req.auth ? inheritedPasswordHash : await bcrypt.hash(temporaryPassword, 12);
    await connection.execute(
      `INSERT INTO ret_usr
        (activo, id, pass, email, privacidad, ip_visitante, id_perfil, fecha_registro, porcentaje_registro)
       VALUES (1, ?, ?, ?, 1, ?, ?, ?, 10)`,
      [clave, passwordHash, correo, ipVisitante, inheritedProfile, dateTime],
    );

    await connection.commit();
    if (req.auth) {
      return res.status(201).json({
        success: true,
        message: "El nuevo establecimiento fue agregado a tu cuenta",
        data: { clave, existingAccount: true, email: correo },
      });
    }
    let emailSent = false;
    try {
      await sendRegistrationCredentials({
        to: correo,
        clave,
        temporaryPassword,
        nombreComercial,
      });
      emailSent = true;
    } catch (mailError) {
      console.error("No fue posible enviar el correo de registro:", mailError.code || mailError.message);
    }
    res.status(201).json({
      success: true,
      message: emailSent
        ? "Registro creado correctamente. Enviamos las credenciales al correo indicado"
        : "Registro creado correctamente, pero no fue posible enviar el correo. Guarda las credenciales mostradas",
      data: { clave, temporaryPassword, emailSent },
    });
  } catch (error) {
    if (connection) await connection.rollback();
    next(error);
  } finally {
    if (connection) connection.release();
  }
});


app.get("/api/establecimientos", publicMapLimiter, async (req, res, next) => {
  try {
    const giro = Number.parseInt(req.query.giro || "1", 10);
    const municipio = req.query.municipio ? Number.parseInt(req.query.municipio, 10) : 0;
    const busqueda = String(req.query.busqueda || "").trim().slice(0, 100);
    if (!Number.isInteger(giro) || giro < 1) {
      return res.status(400).json({ success: false, message: "El giro no es válido" });
    }
    if (!Number.isInteger(municipio) || municipio < 0) {
      return res.status(400).json({ success: false, message: "El municipio no es válido" });
    }
    const conditions = [publicDirectoryCondition("d"), "d.giro = ?"];
    const parameters = [giro];
    if (municipio > 0) {
      conditions.push("d.municipio = ?");
      parameters.push(municipio);
    }
    if (busqueda) {
      conditions.push("(d.nombre_comercial LIKE ? OR d.descripcion LIKE ?)");
      const pattern = `%${busqueda}%`;
      parameters.push(pattern, pattern);
    }
    const [rows] = await pool.execute(
      `SELECT d.nombre_comercial, d.latitud, d.longitud, d.descripcion,
        NULLIF(TRIM(d.telefono_comercial), '') AS telefono_comercial,
        NULLIF(TRIM(d.telefono2), '') AS telefono2,
        NULLIF(TRIM(CONCAT_WS(' ', NULLIF(d.calle, ''), NULLIF(d.numero, ''))), '') AS direccion
       FROM ret_datos_generales d
       WHERE ${conditions.join(" AND ")}`,
      parameters,
    );

    const data = rows
    
      .map((row) => {
        const latitud = Number(row.latitud);
        const rawLongitud = Number(row.longitud);
        const longitud = rawLongitud > 0 ? -rawLongitud : rawLongitud;
        return { ...row, latitud, longitud };
      })
      .filter((row) =>
        Number.isFinite(row.latitud) &&
        Number.isFinite(row.longitud) &&
        row.latitud >= 14 && row.latitud <= 33 &&
        row.longitud >= -119 && row.longitud <= -86
      );
    res.status(200).json({ success: true, data });
  } catch (error) {
    next(error);
  }
});

app.get("/api/directorio/establecimientos", publicMapLimiter, async (req, res, next) => {
  try {
    const giro = req.query.giro ? Number.parseInt(req.query.giro, 10) : 0;
    const municipio = req.query.municipio ? Number.parseInt(req.query.municipio, 10) : 0;
    const busqueda = String(req.query.busqueda || "").trim().slice(0, 100);
    const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
    const pageSize = Math.min(24, Math.max(6, Number.parseInt(req.query.pageSize, 10) || 12));
    if (!Number.isInteger(giro) || giro < 0 || !Number.isInteger(municipio) || municipio < 0) {
      return res.status(400).json({ success: false, message: "Los filtros seleccionados no son válidos" });
    }
    if (giro === 0 && municipio === 0) {
      return res.status(400).json({ success: false, message: "Selecciona un giro o un municipio" });
    }

    const conditions = [publicDirectoryCondition("d")];
    const parameters = [];
    if (giro > 0) {
      conditions.push("d.giro = ?");
      parameters.push(giro);
    }
    if (municipio > 0) {
      conditions.push("d.municipio = ?");
      parameters.push(municipio);
    }
    if (busqueda) {
      const pattern = `%${busqueda}%`;
      conditions.push(`(d.nombre_comercial LIKE ? OR d.descripcion LIKE ? OR m.municipio LIKE ?
        OR d.colonia LIKE ? OR s.descripcion LIKE ?)`);
      parameters.push(pattern, pattern, pattern, pattern, pattern);
    }
    const fromSql = `FROM ret_datos_generales d
      LEFT JOIN ret_giro g ON g.id_giro = d.giro
      LEFT JOIN ret_municipio m ON m.id_municipio = d.municipio
      LEFT JOIN ret_giro_subrubro s ON s.idgiro_subrubro = d.idgiro_subrubro AND s.id_giro = d.giro
      WHERE ${conditions.join(" AND ")}`;
    const offset = (page - 1) * pageSize;
    const [[countRows], [rows]] = await Promise.all([
      pool.execute(`SELECT COUNT(*) AS total ${fromSql}`, parameters),
      pool.execute(
        `SELECT d.clave, d.nombre_comercial, d.giro, g.giro AS giro_nombre,
          d.idgiro_subrubro, s.descripcion AS subrubro, m.municipio, d.colonia,
          d.latitud, d.longitud, d.descripcion,
          NULLIF(TRIM(d.telefono_comercial), '') AS telefono_comercial,
          NULLIF(TRIM(d.telefono2), '') AS telefono2,
          COALESCE(NULLIF(TRIM(d.correo_atncli), ''), NULLIF(TRIM(d.correo), '')) AS correo,
          NULLIF(TRIM(d.web), '') AS web,
          NULLIF(TRIM(CONCAT_WS(', ',
            NULLIF(TRIM(CONCAT_WS(' ', NULLIF(d.calle, ''), NULLIF(d.numero, ''))), ''),
            NULLIF(d.colonia, ''), NULLIF(m.municipio, ''),
            IF(NULLIF(d.cp, '') IS NULL, NULL, CONCAT('C.P. ', d.cp))
          )), '') AS direccion
         ${fromSql}
         ORDER BY d.nombre_comercial ASC, d.id_pts ASC
         LIMIT ${pageSize} OFFSET ${offset}`,
        parameters,
      ),
    ]);
    const data = rows.map((row) => {
      const latitud = Number(row.latitud);
      const rawLongitud = Number(row.longitud);
      const longitud = rawLongitud > 0 ? -rawLongitud : rawLongitud;
      const hasCoordinates = Number.isFinite(latitud) && Number.isFinite(longitud) &&
        latitud >= 14 && latitud <= 33 && longitud >= -119 && longitud <= -86;
      return {
        ...row,
        giro_nombre: decodeLegacyHtmlEntities(row.giro_nombre),
        subrubro: decodeLegacyHtmlEntities(row.subrubro),
        latitud: hasCoordinates ? latitud : null,
        longitud: hasCoordinates ? longitud : null,
        tiene_ubicacion: hasCoordinates,
      };
    });
    const total = Number(countRows[0]?.total || 0);
    res.status(200).json({
      success: true,
      data: { rows: data, total, page, pageSize, pages: Math.max(1, Math.ceil(total / pageSize)) },
    });
  } catch (error) { next(error); }
});

app.use((error, req, res, next) => {
  console.error(error);
  if (error instanceof multer.MulterError) {
    const message = error.code === "LIMIT_FILE_SIZE"
      ? "Cada archivo puede pesar como máximo 20 MB"
      : "No fue posible procesar los archivos adjuntos";
    return res.status(400).json({ success: false, message });
  }
  res.status(500).json({ success: false, message: "No fue posible procesar la solicitud" });
});

module.exports = app;
