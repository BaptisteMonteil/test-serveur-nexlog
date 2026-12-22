// Petites fonctions communes à toutes les pages. Pas de bibliothèque externe :
// l'interface fonctionne sans Internet et tient en quelques dizaines de Kio.

import { DESSINS } from './icones.js';

// ───────────── Construire la page ─────────────

/** Typographie française : espaces insécables devant : ; ? ! et dans « ». */
export const typo = (t) => t.replace(/ ([:;?!»%€])/g, '\u00a0$1').replace(/« /g, '«\u00a0').replace(/(\d) h (\d\d)\b/g, '$1\u00a0h\u00a0$2').replace(/n° /g, 'n°\u00a0').replace(/(\p{L})'(?=\p{L})/gu, '$1’');
// « PC-ACCUEIL » : un nom de machine ne se coupe pas en fin de ligne.
const ENTIER = /(?<![\p{L}\d_-])([A-Z\d_]+(?:-[A-Z\d_]+)+)(?![\p{L}\d_-])/u;

function texte(e, t) {
  if (!(e instanceof HTMLElement) || e instanceof HTMLOptionElement || !t.includes(' ') || !ENTIER.test(t)) return [t];
  return t.split(ENTIER).map((m, i) => {
    if (i % 2 === 0) return m;
    const s = document.createElement('span');
    s.className = 'entier';
    s.textContent = m;
    return s;
  });
}

function ajouter(e, enfants, brut) {
  for (const x of enfants.flat(Infinity)) {
    if (x == null || x === false || x === '') continue;
    if (x instanceof Node) e.append(x);
    else e.append(...(brut ? [String(x)] : texte(e, typo(String(x)))));
  }
}

/**
 * Crée un élément. Le texte passe toujours par des nœuds de texte : une ligne de
 * journal piégée s'affiche telle quelle et ne peut rien exécuter.
 */
export function h(balise, attributs, ...enfants) {
  const e = document.createElement(balise);
  const a = attributs || {};
  for (const [c, v] of Object.entries(a)) {
    if (v == null || v === false || c === 'brut' || c === 'value') continue;
    if (c === 'class') e.className = v;
    else if (c === 'style') for (const [p, x] of Object.entries(v)) e.style.setProperty(p, x);
    else if (c.startsWith('on')) e.addEventListener(c.slice(2), v);
    else e.setAttribute(c, v === true ? '' : c === 'title' || c === 'aria-label' || c === 'placeholder' ? typo(String(v)) : v);
  }
  ajouter(e, enfants, a.brut);
  if (a.value != null) e.value = a.value;
  return e;
}

/** Remplace le contenu d'un élément. */
export function remplir(e, ...enfants) {
  e.replaceChildren();
  ajouter(e, enfants);
  return e;
}

export function icone(nom, taille = 24) {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  for (const [c, v] of Object.entries({
    viewBox: '0 0 24 24', width: taille, height: taille, fill: 'none', stroke: 'currentColor',
    'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', class: 'icone',
  })) s.setAttribute(c, v);
  const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  p.setAttribute('d', DESSINS[nom] || DESSINS.info);
  s.append(p);
  return s;
}

export function svg(balise, attributs, ...enfants) {
  const e = document.createElementNS('http://www.w3.org/2000/svg', balise);
  for (const [c, v] of Object.entries(attributs || {})) if (v != null) e.setAttribute(c, v);
  ajouter(e, enfants);
  return e;
}

export const nox = (etat, taille = 160, alt = '') => h('img', { class: 'nox', src: `/images/nox-${etat}.svg`, width: taille, height: taille, alt });

/** Bouton : genre nuit | vif | clair | lien | danger. */
export const bouton = (texte, genre, action, options = {}) =>
  h('button', { type: options.type || 'button', class: `bouton ${genre}${options.classe ? ` ${options.classe}` : ''}`, onclick: action, disabled: options.inactif, title: options.titre },
    options.icone && icone(options.icone, 18), texte);

/** Lien interne, suivi sans recharger la page. */
export const lien = (vers, attributs, ...enfants) => h('a', { href: vers, ...attributs }, ...enfants);

/** Titre de page souligné du trait bleu et du point orange de la charte. */
export const titrePage = (texte, ...cote) => h('header', { class: 'titre-page' }, h('div', null, h('h1', { tabindex: -1 }, texte), h('span', { class: 'trait' })), cote.length > 0 && h('div', { class: 'titre-actions' }, ...cote));

// ───────────── Parler au serveur ─────────────

export class Refus extends Error {
  constructor(message, code) {
    super(message);
    this.code = code;
  }
}

let surDeconnexion = () => {};
let surLiaison = () => {};
export const brancher = (d, l) => { surDeconnexion = d; surLiaison = l; };

export async function api(methode, chemin, corps) {
  let r;
  try {
    r = await fetch(chemin, {
      method: methode,
      headers: { 'x-nexlog': '1', ...(corps === undefined ? {} : { 'content-type': 'application/json' }) },
      body: corps === undefined ? undefined : JSON.stringify(corps),
    });
  } catch {
    surLiaison(false);
    throw new Refus('Le serveur Nexlog ne répond pas. Vérifiez qu\'il est allumé et que vous êtes sur le même réseau.', 0);
  }
  surLiaison(true);
  const d = await r.json().catch(() => ({}));
  if (r.status === 401 && chemin !== '/api/connexion') {
    surDeconnexion();
    throw new Refus('Votre session est terminée. Reconnectez-vous.', 401);
  }
  if (!r.ok) throw new Refus(d.erreur || 'Le serveur n\'a pas pu répondre à cette demande.', r.status);
  return d;
}
export const lire = (chemin) => api('GET', chemin);

/** « ?a=1&b=2 » à partir des seules valeurs renseignées. */
export function requete(o) {
  const q = new URLSearchParams();
  for (const [c, v] of Object.entries(o)) if (v !== '' && v != null) q.set(c, v);
  const s = q.toString();
  return s ? `?${s}` : '';
}

// ───────────── Dates et nombres ─────────────

const N = new Intl.NumberFormat('fr-FR');
export const nombre = (n) => N.format(n || 0);
// « de » devant un nom : « de PC-COMPTA », « d'ACCUEIL », « d'avril ».
export const de = (nom) => (/^[aeiouàâäéèêëîïôöùûüœæ]/i.test(nom) ? `d'${nom}` : `de ${nom}`);
export const pluriel = (n, un, plusieurs) => `${nombre(n)} ${Math.abs(n) >= 2 ? plusieurs : un}`;

const heure = (d) => `${d.getHours()} h ${String(d.getMinutes()).padStart(2, '0')}`;
const JOURS = ['dimanche', 'lundi', 'mardi', 'mercredi', 'jeudi', 'vendredi', 'samedi'];
const MOIS = ['janvier', 'février', 'mars', 'avril', 'mai', 'juin', 'juillet', 'août', 'septembre', 'octobre', 'novembre', 'décembre'];
const minuit = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();

/** « 1er décembre 2026 » : une date entière, pour ce qui s'imprime. */
export function date(ts, avecAnnee = true) {
  const d = new Date(ts);
  return `${d.getDate() === 1 ? '1er' : d.getDate()} ${MOIS[d.getMonth()]}${avecAnnee ? ` ${d.getFullYear()}` : ''}`;
}

/** « aujourd'hui à 14 h 05 », « hier à 3 h 12 », « lundi 14 décembre à 9 h 30 ». */
export function quand(ts, aveclHeure = true) {
  const d = new Date(ts);
  const e = Math.round((minuit(new Date()) - minuit(d)) / 86400000);
  let j;
  if (e === 0) j = 'aujourd\'hui';
  else if (e === 1) j = 'hier';
  else if (e === -1) j = 'demain';
  else {
    const q = d.getDate() === 1 ? '1er' : d.getDate();
    const a = d.getFullYear() === new Date().getFullYear() ? '' : ` ${d.getFullYear()}`;
    j = Math.abs(e) < 7 ? `${JOURS[d.getDay()]} ${q} ${MOIS[d.getMonth()]}` : `${q} ${MOIS[d.getMonth()]}${a}`;
  }
  return aveclHeure ? `${j} à ${heure(d)}` : j;
}

/** « jusqu'au 28 décembre », « jusqu'à demain ». */
export function jusquAu(ts) {
  const q = quand(ts, false);
  return /^(demain|aujourd)/.test(q) ? `jusqu'à ${q}` : `jusqu'au ${q}`;
}

/** « à l'instant », « il y a 12 min », puis la date. */
export function ilya(ts) {
  const s = (Date.now() - ts) / 1000;
  if (s < 60) return 'à l\'instant';
  if (s < 3600) return `il y a ${Math.floor(s / 60)} min`;
  if (s < 6 * 3600) return `il y a ${Math.floor(s / 3600)} h`;
  return quand(ts);
}

export function duree(ms) {
  const m = Math.round(ms / 60000);
  if (m < 1) return 'moins d\'une minute';
  if (m < 60) return pluriel(m, 'minute', 'minutes');
  const hh = Math.round(m / 60);
  if (hh < 48) return pluriel(hh, 'heure', 'heures');
  return pluriel(Math.round(hh / 24), 'jour', 'jours');
}

export function octets(o) {
  for (const [u, p] of [['To', 1e12], ['Go', 1e9], ['Mo', 1e6], ['Ko', 1e3]]) if (o >= p) return `${(o / p).toLocaleString('fr-FR', { maximumFractionDigits: o / p < 10 ? 1 : 0 })} ${u}`;
  return `${o || 0} octets`;
}

/** Heure précise, pour les chronologies. */
export const horodatage = (ts) => new Date(ts).toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });

export const liste = (l) => (l.length < 2 ? l.join('') : `${l.slice(0, -1).join(', ')} et ${l[l.length - 1]}`);

// ───────────── Éléments partagés ─────────────

export const NIVEAUX = [
  { classe: 'vert', texte: 'Pour information', icone: 'coche' },
  { classe: 'orange', texte: 'À vérifier', icone: 'question' },
  { classe: 'rouge', texte: 'Urgent', icone: 'alerte' },
];
export const STATUTS = { nouvelle: 'Nouvelle', en_cours: 'Prise en charge', resolue: 'Résolue', faux_positif: 'C\'était normal', info: 'Pour information' };

/** Pastille de niveau : couleur, forme et mot, jamais la couleur seule. */
export const etiquette = (niveau, texte) => {
  const n = NIVEAUX[niveau] || NIVEAUX[0];
  return h('span', { class: `etiquette ${n.classe}` }, icone(n.icone, 16), texte || n.texte);
};

export function annoncer(texte, genre = 'ok') {
  let z = document.getElementById('annonces');
  if (!z) document.body.append((z = h('div', { id: 'annonces', role: 'status', 'aria-live': 'polite' })));
  const a = h('div', { class: `annonce ${genre}` }, icone(genre === 'ok' ? 'coche' : 'alerte', 20), h('span', null, texte));
  z.append(a);
  setTimeout(() => a.classList.add('part'), genre === 'ok' ? 3500 : 7000);
  setTimeout(() => a.remove(), genre === 'ok' ? 3900 : 7400);
}

/**
 * Lance une action depuis un bouton : le bloque pendant l'attente, affiche
 * l'erreur s'il y en a une. Renvoie vrai si tout s'est bien passé.
 */
export async function agir(b, action, succes) {
  const btn = b?.currentTarget || b;
  if (btn?.disabled) return false;
  if (btn) { btn.disabled = true; btn.classList.add('attente'); }
  try {
    await action();
    if (succes) annoncer(succes);
    return true;
  } catch (e) {
    annoncer(e.message, 'erreur');
    return false;
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('attente'); }
  }
}

/** Fenêtre de dialogue. `contenu(fermer)` renvoie les éléments à afficher. */
export function dialogue(titre, contenu, options = {}) {
  const id = `d${Math.random().toString(36).slice(2, 8)}`;
  const d = h('dialog', { class: `dialogue ${options.classe || ''}`, 'aria-labelledby': id });
  const fermer = () => d.close();
  d.append(
    h('div', { class: 'dialogue-tete' }, h('h2', { id, tabindex: -1 }, titre), h('button', { type: 'button', class: 'rond', 'aria-label': 'Fermer', onclick: fermer }, icone('croix', 20))),
    h('div', { class: 'dialogue-corps' }, contenu(fermer)),
  );
  d.addEventListener('close', () => { d.remove(); options.surFermeture?.(); });
  // Un clic à côté ferme, sauf si une saisie serait perdue.
  d.addEventListener('pointerdown', (e) => { if (e.target === d && !d.querySelector('form')) fermer(); });
  document.body.append(d);
  d.showModal();
  // Prêt à écrire s'il y a une saisie ; au doigt, on n'ouvre pas le clavier d'office.
  const saisie = matchMedia('(hover: hover)').matches && d.querySelector('.dialogue-corps :is(input, select, textarea):not([type=hidden], [disabled])');
  (saisie || d.querySelector('h2')).focus();
  return fermer;
}

export const confirmer = (titre, texte, action, faire, danger = true) =>
  dialogue(titre, (fermer) => [
    h('p', null, texte),
    h('div', { class: 'actions' }, bouton('Annuler', 'clair', fermer), bouton(action, danger ? 'danger' : 'nuit', async (e) => { if (await agir(e, faire)) fermer(); })),
  ]);

let numeroChamp = 0;
/** Champ de formulaire avec son libellé et son aide. */
export function champ(nom, libelle, o = {}) {
  const id = `c${++numeroChamp}`;
  const aide = o.aide && h('p', { class: 'aide', id: `${id}a` }, o.aide);
  const commun = { id, name: nom, required: o.requis, disabled: o.inactif, 'aria-describedby': aide ? `${id}a` : null, value: o.valeur ?? '' };
  let saisie;
  if (o.choix) saisie = h('select', commun, o.choix.map(([v, t]) => h('option', { value: v }, t)));
  else if (o.type === 'long') saisie = h('textarea', { ...commun, rows: o.lignes || 3, maxlength: o.max, placeholder: o.exemple });
  else {
    saisie = h('input', {
      ...commun, type: o.type || 'text', autocomplete: o.auto || 'off', placeholder: o.exemple, min: o.min, max: o.type === 'number' || o.type === 'range' ? o.max : null,
      maxlength: o.type === 'number' ? null : o.max, step: o.pas, inputmode: o.clavier, autofocus: o.premier, minlength: o.minimum, spellcheck: 'false', autocapitalize: 'none',
    });
  }
  if (o.choix) saisie.value = o.valeur ?? o.choix[0]?.[0] ?? '';
  return h('div', { class: `champ ${o.classe || ''}` }, h('label', { for: id }, libelle, o.facultatif && h('span', { class: 'facultatif' }, ' (facultatif)')), saisie, o.unite && h('span', { class: 'unite' }, o.unite), aide);
}

export function interrupteur(nom, libelle, actif, o = {}) {
  const id = `c${++numeroChamp}`;
  const i = h('input', { type: 'checkbox', role: 'switch', id, name: nom, onchange: o.change, disabled: o.inactif });
  i.checked = !!actif;
  return h('div', { class: 'interrupteur' }, i, h('label', { for: id }, h('span', null, libelle), o.aide && h('span', { class: 'aide' }, o.aide)));
}

export const valeurs = (form) => Object.fromEntries(new FormData(form));

/** Formulaire : `envoyer` reçoit les valeurs ; l'erreur s'affiche près du bouton. */
export function formulaire(contenu, texteBouton, envoyer, o = {}) {
  const erreur = h('p', { class: 'erreur-form', role: 'alert', hidden: true });
  const b = h('button', { type: 'submit', class: `bouton ${o.genre || 'nuit'}` }, texteBouton);
  const f = h('form', { class: o.classe, novalidate: false }, contenu, erreur, h('div', { class: 'actions' }, o.avant, b));
  f.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (b.disabled) return;
    erreur.hidden = true;
    b.disabled = true;
    b.classList.add('attente');
    try {
      await envoyer(valeurs(f), f);
    } catch (x) {
      remplir(erreur, icone('alerte', 18), x.message);
      erreur.hidden = false;
    } finally {
      b.disabled = false;
      b.classList.remove('attente');
    }
  });
  return f;
}

export async function copier(texte, b) {
  try {
    await navigator.clipboard.writeText(texte);
  } catch {
    // Presse-papiers refusé (page en http, vieux navigateur) : méthode de secours.
    const z = h('textarea', { class: 'hors-ecran', brut: true });
    z.value = texte;
    (b?.closest('dialog') || document.body).append(z);
    z.select();
    document.execCommand('copy');
    z.remove();
  }
  annoncer('Copié');
}

/** Texte à copier (commande, empreinte) avec son bouton. */
export const aCopier = (texte, libelle = 'Copier', long = false) => h('div', { class: `a-copier${long ? ' long' : ''}` }, h('code', { brut: true, tabindex: 0 }, texte), bouton(libelle, 'vif', (e) => copier(texte, e.currentTarget), { icone: 'copier' }));

/** Onglets reliés à l'adresse : on peut les ouvrir directement ou les envoyer. */
export const onglets = (libelle, l, actif) =>
  h('nav', { class: 'onglets', 'aria-label': libelle }, l.filter(Boolean).map(([vers, texte, n]) => lien(vers, { 'aria-current': vers === actif ? 'page' : null }, texte, n > 0 && h('span', { class: 'compteur' }, nombre(n)))));

export const vide = (titre, texte, ...suite) => h('div', { class: 'vide' }, nox('veille', 140), h('h2', null, titre), texte && h('p', null, texte), ...suite);

export const attente = () => h('div', { class: 'chargement', role: 'status' }, h('span', { class: 'hors-ecran' }, 'Chargement'));

// ───────────── Glossaire ─────────────

const MOTS = {
  agent: 'Petit programme installé sur chaque ordinateur surveillé. Il lit les journaux de sécurité et les envoie à votre serveur Nexlog. Il ne peut rien modifier.',
  evenement: 'Une ligne notée par un ordinateur dans son journal : quelqu\'un s\'est connecté, un programme a démarré, un réglage a changé.',
  signal: 'Un événement, ou une suite d\'événements, que l\'une des règles de Nexlog reconnaît comme pouvant être suspect. La plupart sont écartés après vérification du contexte.',
  habitude: 'Un comportement que Nexlog a vu assez souvent ici pour le considérer comme normal : telle personne sur telle machine, telle tâche chaque nuit.',
  exception: 'Une consigne que vous donnez à Nexlog : « ceci est normal, ne m\'en parlez plus ». Elle peut porter sur une machine, un compte ou une adresse.',
  prestataire: 'La personne ou l\'entreprise qui s\'occupe de votre informatique. Nexlog la prévient quand une alerte dépasse ce que vous pouvez régler seul.',
  score: 'De 0 à 100. En dessous de 40, Nexlog garde l\'information sans vous déranger. De 40 à 69, il vous pose une question. À partir de 70, il prévient tout le monde.',
  mitre: 'Catalogue public des techniques utilisées par les pirates. Le numéro permet à votre prestataire de retrouver la fiche détaillée.',
  sensibilite: 'Déplace les seuils d\'alerte. Plus haut : davantage de questions. Plus bas : seulement ce qui est très suspect.',
  empreinte: 'Suite de caractères calculée à partir d\'un fichier ou d\'un certificat. Si une seule lettre change dans le fichier, l\'empreinte change entièrement.',
};

/** Mot expliqué : souligné de pointillés, définition au clic. */
export function mot(cle, texte) {
  const b = h('button', { type: 'button', class: 'mot', 'aria-expanded': 'false' }, texte);
  b.addEventListener('click', () => {
    const deja = b.nextElementSibling?.classList.contains('definition') ? b.nextElementSibling : null;
    document.querySelectorAll('.definition').forEach((d) => { d.previousElementSibling?.setAttribute('aria-expanded', 'false'); d.remove(); });
    if (deja) return;
    b.after(h('span', { class: 'definition', role: 'note' }, MOTS[cle]));
    b.setAttribute('aria-expanded', 'true');
  });
  return b;
}

// ───────────── Mémoire du navigateur ─────────────

/** Préférences d'affichage. Le navigateur peut les refuser : ce n'est pas grave. */
export const souvenir = {
  lire: (c, defaut) => { try { return localStorage.getItem(`nexlog.${c}`) ?? defaut; } catch { return defaut; } },
  noter: (c, v) => { try { localStorage.setItem(`nexlog.${c}`, v); } catch { /* sans effet */ } },
};
