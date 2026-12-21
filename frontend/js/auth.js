// frontend/js/auth.js
// Autenticación Firebase JS SDK v10+ modular con 2FA TOTP obligatorio (tokens solo en memoria).

import { initializeApp } from "https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js";
import {
  getAuth,
  getMultiFactorResolver,
  multiFactor,
  onAuthStateChanged,
  signInWithEmailAndPassword,
  signOut,
  TotpMultiFactorGenerator,
} from "https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js";

let firebaseApp = null;
let firebaseAuth = null;

/**
 * Carga la configuración pública de Firebase desde FastAPI e inicializa Auth.
 */
export async function initFirebaseAuth() {
  const response = await fetch("/api/v1/public/firebase-config", {
    method: "GET",
    headers: { Accept: "application/json" },
  });

  if (!response.ok) {
    throw new Error("No se pudo obtener la configuración pública de Firebase.");
  }

  const config = await response.json();
  if (!config.apiKey || !config.authDomain || !config.projectId) {
    return { configured: false, auth: null };
  }

  if (!firebaseApp) {
    firebaseApp = initializeApp({
      apiKey: config.apiKey,
      authDomain: config.authDomain,
      projectId: config.projectId,
    });
    firebaseAuth = getAuth(firebaseApp);
  }

  return { configured: true, auth: firebaseAuth };
}

export function subscribeAuthState(callback) {
  if (!firebaseAuth) {
    return () => {};
  }
  return onAuthStateChanged(firebaseAuth, callback);
}

/**
 * Obtiene siempre el ID Token al vuelo desde memoria de Firebase Auth.
 */
export async function getFreshIdToken(forceRefresh = false) {
  if (!firebaseAuth || !firebaseAuth.currentUser) {
    return null;
  }
  return firebaseAuth.currentUser.getIdToken(forceRefresh);
}

export function getCurrentFirebaseUser() {
  return firebaseAuth ? firebaseAuth.currentUser : null;
}

/**
 * Inicia sesión con Email + Password.
 * Si el usuario ya tiene 2FA TOTP enrolado, captura auth/multi-factor-auth-required
 * y devuelve el MultiFactorResolver para solicitar el código de 6 dígitos.
 */
export async function loginWithEmailAndPassword(email, password) {
  if (!firebaseAuth) {
    throw new Error("Firebase Auth no está inicializado.");
  }

  try {
    const credential = await signInWithEmailAndPassword(firebaseAuth, email.trim(), password);
    return { status: "SIGNED_IN", user: credential.user, resolver: null };
  } catch (error) {
    if (error && error.code === "auth/multi-factor-auth-required") {
      const resolver = getMultiFactorResolver(firebaseAuth, error);
      return { status: "MFA_CHALLENGE", user: null, resolver };
    }
    throw error;
  }
}

/**
 * Resuelve el desafío 2FA TOTP de un usuario ya enrolado usando TotpMultiFactorGenerator.
 */
export async function resolveTotpSignInChallenge(resolver, verificationCode) {
  const cleanCode = String(verificationCode || "").trim();
  if (!/^\d{6}$/.test(cleanCode)) {
    throw new Error("El código TOTP debe contener exactamente 6 dígitos numéricos.");
  }

  const totpHint =
    (resolver.hints || []).find(
      (hint) => hint.factorId === TotpMultiFactorGenerator.FACTOR_ID
    ) || resolver.hints[0];

  if (!totpHint) {
    throw new Error("No se encontró un factor TOTP configurado para esta cuenta.");
  }

  const assertion = TotpMultiFactorGenerator.assertionForSignIn(totpHint.uid, cleanCode);
  const credential = await resolver.resolveSignIn(assertion);
  await credential.user.getIdToken(true);
  return credential.user;
}

/**
 * Inicia el enrolamiento obligatorio de 2FA TOTP generando el secreto y la URI otpauth:// para QR.
 */
export async function generateTotpEnrollmentSecret() {
  const user = getCurrentFirebaseUser();
  if (!user) {
    throw new Error("Debes iniciar sesión antes de configurar 2FA.");
  }

  const multiFactorSession = await multiFactor(user).getSession();
  const totpSecret = await TotpMultiFactorGenerator.generateSecret(multiFactorSession);
  const accountLabel = user.email || user.uid;
  const qrUri = totpSecret.generateQrCodeUrl(accountLabel, "SentinelRecon");

  return {
    totpSecret,
    secretKey: totpSecret.secretKey,
    qrUri,
  };
}

/**
 * Confirma el enrolamiento TOTP en Google Authenticator y fuerza renovación del JWT
 * para incluir el claim firebase.sign_in_second_factor.
 */
export async function confirmTotpEnrollment(totpSecret, verificationCode) {
  const user = getCurrentFirebaseUser();
  if (!user) {
    throw new Error("Sesión expirada. Inicia sesión nuevamente.");
  }

  const cleanCode = String(verificationCode || "").trim();
  if (!/^\d{6}$/.test(cleanCode)) {
    throw new Error("El código de confirmación debe tener 6 dígitos.");
  }

  const assertion = TotpMultiFactorGenerator.assertionForEnrollment(totpSecret, cleanCode);
  await multiFactor(user).enroll(assertion, "Google Authenticator");
  await user.getIdToken(true);
  return user;
}

/**
 * Cierra la sesión activa en Firebase Auth.
 */
export async function logoutCurrentUser() {
  if (firebaseAuth) {
    await signOut(firebaseAuth);
  }
}

export function formatAuthError(error) {
  const code = error && error.code ? error.code : "";
  const map = {
    "auth/invalid-credential": "Credenciales inválidas. Verifica tu correo y contraseña.",
    "auth/wrong-password": "Contraseña incorrecta.",
    "auth/user-not-found": "No existe una cuenta registrada con ese correo.",
    "auth/too-many-requests": "Demasiados intentos fallidos. Espera unos minutos antes de reintentar.",
    "auth/invalid-verification-code": "Código 2FA inválido o vencido. Revisa Google Authenticator.",
    "auth/requires-recent-login": "Por seguridad, vuelve a iniciar sesión para configurar tu 2FA.",
    "auth/unverified-email": "Debes verificar tu correo electrónico antes de activar 2FA TOTP.",
  };
  return map[code] || (error && error.message ? error.message : "Error de autenticación.");
}
