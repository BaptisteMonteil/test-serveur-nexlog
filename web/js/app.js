// Coquille de l'application : menu, adresses, connexion, rafraîchissement.

import { api, attente, brancher, h, icone, lien, lire, nombre, remplir, typo } from './outils.js';
import { afficherAssistant, afficherConnexion } from './entree.js';
import * as accueil from './accueil.js';
import * as alertes from './alertes.js';
import * as alerte from './alerte.js';
import * as machines from './machines.js';
import * as rapport from './rapport.js';
import * as journaux from './journaux.js';
import * as detection from './detection.js';
import * as reglages from './reglages.js';

const app = document.getElementById('app');

// [adresse, page, libellé du menu, icône, accès]
const PAGES = [
  [/^\/$/, accueil, 'Accueil', 'accueil', 'tous', '/'],
  [/^\/alertes$/, alertes, 'Alertes', 'cloche', 'tous', '/alertes'],
  [/^\/alertes\/(\d+)$/, alerte],
  [/^\/machines$/, machines, 'Machines', 'machine', 'tous', '/machines'],
  [/^\/rapport$/, rapport, 'Rapport', 'rapport', 'tous', '/rapport'],
  [/^\/journaux$/, journaux, 'Journaux', 'journal', 'technicien', '/journaux'],
  [/^\/detection(?:\/([a-z]+))?$/, detection, 'Détection', 'detection', 'technicien', '/detection'],
  [/^\/reglages(?:\/([a-z]+))?$/, reglages, 'Réglages', 'reglages', 'tous', '/reglages'],
];

const etat = { moi: null, synthese: null, page: null, tour: 0, liaison: true };

/** Ce que chaque page reçoit. */
export const contexte = {
  get moi() { return etat.moi; },
  get synthese() { return etat.synthese; },
  get technicien() { return etat.moi?.role !== 'lecteur'; },
  get admin() { return etat.moi?.role === 'admin'; },
  aller,
  recharger: () => garderLaPlace(() => ouvrir(false)),
  rafraichir: veiller,
};

export function aller(chemin, remplacer = false) {
  history[remplacer ? 'replaceState' : 'pushState'](null, '', chemin);
  return ouvrir(true);
}

function titre(texte) {
  const n = (etat.synthese?.rouges || 0) + (etat.synthese?.oranges || 0);
  document.title = `${n > 0 ? `(${n}) ` : ''}${typo(texte)} – Nexlog`;
}

// ───────────── Menu ─────────────

function menu() {
  const visible = PAGES.filter((p) => p[2] && (p[4] === 'tous' || contexte.technicien));
  const entree = ([, , libelle, dessin, , vers]) =>
    h('li', null, lien(vers, { class: 'menu-lien', 'data-vers': vers }, icone(dessin), h('span', null, libelle), vers === '/alertes' && h('span', { class: 'compteur', id: 'compteur-alertes', hidden: true })));
  const principal = visible.filter((p) => p[4] === 'tous' && p[5] !== '/reglages');
  const second = visible.filter((p) => !principal.includes(p));
  return h('nav', { class: 'menu', 'aria-label': 'Menu principal' },
    lien('/', { class: 'menu-logo', 'aria-label': 'Nexlog, accueil' }, h('img', { src: '/images/logo-clair.svg', alt: '', width: 142, height: 40 })),
    h('ul', null, principal.map(entree)),
    h('ul', { class: 'menu-second' }, second.map(entree)),
    h('div', { class: 'menu-pied' },
      h('div', { class: 'menu-moi' }, h('strong', null, etat.moi.nom), h('span', null, { admin: 'Administrateur', prestataire: 'Prestataire', lecteur: 'Lecture seule' }[etat.moi.role])),
      h('button', { type: 'button', class: 'rond clair', title: 'Se déconnecter', 'aria-label': 'Se déconnecter', onclick: deconnecter }, icone('sortie', 20))));
}

async function deconnecter() {
  await api('POST', '/api/deconnexion').catch(() => {});
  etat.moi = null;
  etat.synthese = null;
  history.replaceState(null, '', '/');
  demarrer();
}

function marquerMenu() {
  const ici = location.pathname;
  for (const a of app.querySelectorAll('.menu-lien')) {
    const v = a.dataset.vers;
    const actif = v === '/' ? ici === '/' : ici === v || ici.startsWith(`${v}/`);
    if (actif) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  const c = document.getElementById('compteur-alertes');
  if (c && etat.synthese) {
    const n = etat.synthese.rouges + etat.synthese.oranges;
    c.hidden = n === 0;
    c.classList.toggle('rouge', etat.synthese.rouges > 0);
    remplir(c, nombre(n), h('span', { class: 'hors-ecran' }, ' à traiter'));
  }
}

function coquille() {
  remplir(app,
    h('a', { class: 'evitement', href: '#contenu' }, 'Aller au contenu'),
    menu(),
    h('div', { class: 'cadre' }, h('div', { id: 'liaison', class: 'liaison', role: 'status', hidden: true }), h('main', { id: 'contenu', tabindex: -1 })));
}

// ───────────── Pages ─────────────

async function ouvrir(nouvelle) {
  if (!etat.moi) return demarrer();
  if (!document.getElementById('contenu')) coquille();
  const trouve = PAGES.map((p) => [p, location.pathname.replace(/(.)\/$/, '$1').match(p[0])]).find(([, m]) => m);
  if (!trouve) return aller('/', true);
  const [page, m] = trouve;
  if (page[4] === 'technicien' && !contexte.technicien) return aller('/', true);
  const tour = ++etat.tour;
  const zone = h('div', { class: 'page' });
  const contenu = document.getElementById('contenu');
  marquerMenu();
  if (nouvelle) {
    remplir(contenu, attente());
    scrollTo(0, 0);
  }
  etat.page = null;
  try {
    if (!etat.synthese) etat.synthese = await lire('/api/synthese');
    const p = await page[1].afficher(zone, m.slice(1), contexte);
    if (tour !== etat.tour) return undefined; // on a déjà changé de page
    etat.page = p || {};
  } catch (e) {
    if (tour !== etat.tour || !etat.moi) return undefined;
    remplir(zone, h('div', { class: 'vide' }, h('h1', { tabindex: -1 }, e.code === 404 ? 'Cette page n\'existe pas' : 'Impossible d\'afficher cette page'), h('p', null, e.message), lien('/', { class: 'bouton nuit' }, 'Revenir à l\'accueil')));
    etat.page = {};
  }
  remplir(contenu, zone);
  marquerMenu();
  const h1 = zone.querySelector('h1');
  titre(etat.page.titre || h1?.textContent || 'Accueil');
  if (nouvelle) h1?.focus({ preventScroll: true });
  return undefined;
}

/** Redessine sans faire perdre sa place à qui navigue au clavier. */
async function garderLaPlace(faire) {
  const signe = (e) => [e.tagName, e.getAttribute('href'), e.getAttribute('aria-label'), e.textContent].join('|');
  const contenu = document.getElementById('contenu');
  const actif = document.activeElement;
  const s = contenu?.contains(actif) && actif !== contenu ? signe(actif) : '';
  await faire();
  if (!s || actif.isConnected) return;
  const e = [...contenu.querySelectorAll('a, button, summary, [tabindex]')].find((x) => signe(x) === s);
  (e || contenu.querySelector('h1'))?.focus({ preventScroll: true });
}

/** Toutes les dix secondes, si la page est visible. */
async function veiller() {
  if (!etat.moi || document.hidden) return;
  try {
    etat.synthese = await lire('/api/synthese');
    marquerMenu();
    const h1 = document.querySelector('#contenu h1');
    if (h1) titre(etat.page?.titre || h1.textContent);
    // Ne rien redessiner sous les doigts de quelqu'un qui écrit.
    const actif = document.activeElement;
    const ecrit = actif && actif.closest?.('#contenu, dialog') && /^(INPUT|TEXTAREA|SELECT)$/.test(actif.tagName);
    if (!ecrit) await garderLaPlace(async () => etat.page?.rafraichir?.());
  } catch { /* la liaison perdue est déjà signalée */ }
}

function surLiaison(ok) {
  if (ok === etat.liaison) return;
  etat.liaison = ok;
  const l = document.getElementById('liaison');
  if (!l) return;
  l.hidden = ok;
  remplir(l, icone('alerte', 18), 'Le serveur Nexlog ne répond plus. Nouvel essai toutes les dix secondes.');
}

// ───────────── Départ ─────────────

async function demarrer() {
  etat.page = null;
  etat.tour++;
  let a;
  try {
    a = await lire('/api/accueil');
  } catch (e) {
    remplir(app, h('div', { class: 'vide plein' }, h('h1', null, 'Nexlog ne répond pas'), h('p', null, e.message), h('button', { class: 'bouton nuit', type: 'button', onclick: demarrer }, 'Réessayer')));
    return;
  }
  const suite = async () => {
    etat.moi = await lire('/api/moi');
    await ouvrir(true);
  };
  if (!a.initialise) {
    document.title = 'Installation – Nexlog';
    return afficherAssistant(app, async () => { history.replaceState(null, '', '/machines?ajouter=1'); await suite(); });
  }
  try {
    const r = await fetch('/api/moi');
    if (r.ok) {
      etat.moi = await r.json();
      return ouvrir(true);
    }
  } catch { /* on affiche la page de connexion */ }
  document.title = 'Connexion – Nexlog';
  return afficherConnexion(app, suite);
}

brancher(() => {
  if (!etat.moi) return;
  etat.moi = null;
  document.querySelectorAll('dialog[open]').forEach((d) => d.close());
  demarrer();
}, surLiaison);

document.addEventListener('click', (e) => {
  const a = e.target.closest?.('a[href]');
  if (!a || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || a.target || a.hasAttribute('download')) return;
  const u = new URL(a.href);
  if (u.origin !== location.origin || u.pathname === location.pathname && u.hash || u.pathname.startsWith('/r/') || u.pathname.includes('.')) return;
  e.preventDefault();
  a.closest('dialog')?.close();
  aller(u.pathname + u.search);
});
addEventListener('popstate', () => ouvrir(true));
document.addEventListener('visibilitychange', () => { if (!document.hidden) veiller(); });
setInterval(veiller, 10000);
demarrer();
