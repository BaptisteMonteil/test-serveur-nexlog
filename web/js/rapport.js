// Le rapport du mois : une page à imprimer ou à garder en PDF.

import { bouton, date, de, duree, etiquette, h, icone, lien, lire, nombre, pluriel, remplir, requete, titrePage } from './outils.js';

const mois = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;

function constat(r) {
  if (r.machines === 0) return 'Nexlog ne surveille encore aucune machine.';
  const n = r.rouges + r.oranges;
  if (n === 0) return `Aucun incident ce mois-ci. Nexlog a surveillé ${pluriel(r.machines, 'machine', 'machines')} sans rien relever d'inquiétant.`;
  const u = r.rouges === 0 ? 'aucune n\'était urgente' : r.rouges === 1 ? 'dont une urgente' : `dont ${r.rouges} urgentes`;
  return `Nexlog a relevé ${pluriel(n, 'situation', 'situations')} à vérifier, ${u}. ${r.closes === n ? 'Toutes sont classées.' : `${pluriel(n - r.closes, 'reste', 'restent')} à classer.`}`;
}

function feuille(r) {
  const e = r.entonnoir;
  const chiffre = (v, t) => h('div', null, h('strong', null, v), h('span', null, t));
  return h('article', { class: 'feuille' },
    h('header', null, h('img', { src: '/images/logo.svg', alt: 'Nexlog', width: 142, height: 40 }), h('div', null, h('strong', null, r.entreprise || 'Votre entreprise'), h('span', null, r.nom))),
    h('h2', { class: 'feuille-titre' }, `La sécurité de votre informatique en ${r.nom}`),
    h('div', { class: 'feuille-tete' },
      h('div', { class: 'note' }, h('span', null, 'Vigilance'), h('strong', null, String(r.score)), h('span', null, 'sur 100')),
      h('p', { class: 'grand' }, constat(r))),
    h('div', { class: 'chiffres' }, chiffre(nombre(r.machines), r.machines > 1 ? 'machines surveillées' : 'machine surveillée'), chiffre(nombre(e.recus), 'événements lus'), chiffre(nombre(e.ecartes), 'signaux écartés sans vous déranger'), chiffre(nombre(r.rouges + r.oranges), 'alertes transmises')),
    r.prise_ms != null && h('p', null, `Une alerte est prise en charge en ${duree(r.prise_ms)} en moyenne${r.resolution_ms != null ? `, et classée en ${duree(r.resolution_ms)}` : ''}.${r.normales > 0 ? ` ${pluriel(r.normales, 'alerte s\'est révélée normale', 'alertes se sont révélées normales')} : Nexlog s'en souvient.` : ''}`),
    h('h3', null, 'À améliorer'),
    h('p', { class: 'discret' }, 'La note de vigilance mesure votre organisation : machines suivies, alertes traitées à temps, e-mails réglés.'),
    r.points.length === 0 ? h('p', null, icone('coche', 18), ' Rien à redire : tout est à jour.')
      : h('ul', { class: 'points-perdus' }, r.points.map((p) => h('li', null, h('b', null, `\u2212${Math.abs(p.points)}`), h('span', null, h('strong', null, p.texte), '. ', p.action)))),
    r.faits.length > 0 && [h('h3', null, 'Les faits marquants'),
      h('ul', { class: 'faits-marquants' }, r.faits.map((f) => h('li', null, etiquette(f.niveau), h('span', null, lien(`/alertes/${f.id}`, null, f.titre), h('span', { class: 'discret' }, `${date(f.cree, false)}, ${f.close ? `classée en ${duree(f.close - f.cree)}` : 'encore ouverte'}`)))))],
    h('footer', null, h('p', null, `Rapport établi par Nexlog le ${date(r.genere)}${r.prestataire ? `, pour ${r.entreprise || 'l\'entreprise'} et ${r.prestataire}` : ''}.`),
      h('p', null, 'Ce document peut servir de preuve de surveillance dans une démarche ISO 27001 ou NIS2. Il ne vaut pas à lui seul conformité.')));
}

export async function afficher(zone) {
  const q = new URLSearchParams(location.search).get('mois') || '';
  const r = await lire(`/api/rapport${requete({ mois: q })}`);
  const [a, m] = r.mois.split('-').map(Number);
  const avant = mois(new Date(a, m - 2, 1));
  const apres = mois(new Date(a, m, 1));
  remplir(zone,
    titrePage('Rapport', bouton('Imprimer ou enregistrer en PDF', 'nuit', () => print(), { icone: 'imprimer' })),
    h('nav', { class: 'mois', 'aria-label': 'Choisir le mois' },
      lien(`/rapport?mois=${avant}`, { class: 'rond', 'aria-label': 'Mois précédent' }, icone('retour', 20)), h('span', null, r.nom),
      apres <= mois(new Date()) ? lien(`/rapport?mois=${apres}`, { class: 'rond', 'aria-label': 'Mois suivant' }, icone('droite', 20)) : h('span', { class: 'rond inactif' }, icone('droite', 20))),
    feuille(r));
  return { titre: `Rapport ${de(r.nom)}` };
}
