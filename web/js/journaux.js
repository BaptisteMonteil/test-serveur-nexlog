// Les journaux : tout ce que Nexlog a gardé, en phrases, avec le texte d'origine.

import { evenement } from './alerte.js';
import { champ, h, lire, nombre, remplir, requete, titrePage } from './outils.js';

const HEURE = 3600000;
const PERIODES = [['1', 'La dernière heure'], ['24', 'Les dernières 24 heures'], ['168', 'Les 7 derniers jours'], ['720', 'Les 30 derniers jours'], ['', 'Tout ce qui est conservé']];
const FAMILLES = [['', 'Tout'], ['connexions', 'Connexions'], ['comptes', 'Comptes'], ['droits', 'Droits'], ['programmes', 'Programmes'], ['protection', 'Protection'], ['materiel', 'Matériel'], ['systeme', 'Système']];

export async function afficher(zone) {
  const q = new URLSearchParams(location.search);
  const f = { periode: q.get('periode') ?? '24', machine: q.get('machine') || '', famille: q.get('famille') || '', compte: q.get('compte') || '', ip: q.get('ip') || '', texte: q.get('texte') || '' };
  const autour = Number(q.get('autour')) || 0;
  const { machines } = await lire('/api/machines');
  const form = h('form', { class: 'filtres', role: 'search' },
    champ('periode', 'Période', { choix: autour ? [['autour', 'Autour de l\'alerte'], ...PERIODES] : PERIODES, valeur: autour ? 'autour' : f.periode }),
    champ('machine', 'Machine', { choix: [['', 'Toutes'], ...machines.map((m) => [String(m.id), m.surnom || m.nom])], valeur: f.machine }),
    champ('famille', 'Sujet', { choix: FAMILLES, valeur: f.famille }),
    champ('compte', 'Compte', { valeur: f.compte }),
    champ('ip', 'Adresse', { valeur: f.ip }),
    champ('texte', 'Contient', { valeur: f.texte }));
  const compte = h('p', { class: 'discret', role: 'status' });
  const resultat = h('div', { class: 'chronologie longue' });
  let l = [];
  let tour = 0;

  const filtres = () => {
    const v = Object.fromEntries(new FormData(form));
    const { periode, ...reste } = v;
    if (periode === 'autour') return { ...reste, depuis: autour - HEURE, jusqu: autour + HEURE };
    return { ...reste, depuis: periode ? Date.now() - Number(periode) * HEURE : '' };
  };
  async function charger(suite) {
    const ici = ++tour;
    const dernier = suite && l[l.length - 1];
    resultat.classList.add('attente');
    try {
      const d = await lire(`/api/journaux${requete({ ...filtres(), avant: dernier?.ts, avant_id: dernier?.id })}`);
      if (ici !== tour) return;
      l = suite ? l.concat(d.evenements) : d.evenements;
      remplir(compte, l.length === 0 ? 'Aucun événement ne correspond.' : `${nombre(l.length)}${d.suite ? ' premiers' : ''} événements, du plus récent au plus ancien. Cliquez sur une ligne pour voir le texte d'origine.`);
      remplir(resultat, l.map((e) => evenement(e, true)), d.suite && h('button', { type: 'button', class: 'bouton clair', onclick: () => charger(true) }, 'Voir les précédents'));
    } finally {
      resultat.classList.remove('attente');
    }
  }
  let minuteur;
  const relancer = (delai) => {
    clearTimeout(minuteur);
    minuteur = setTimeout(() => {
      const v = Object.fromEntries(new FormData(form));
      if (v.periode !== 'autour') history.replaceState(null, '', `/journaux${requete({ ...v, periode: v.periode === '24' ? null : v.periode })}`);
      charger();
    }, delai);
  };
  form.addEventListener('submit', (e) => { e.preventDefault(); relancer(0); });
  form.addEventListener('change', () => relancer(0));
  form.addEventListener('input', (e) => { if (e.target.tagName === 'INPUT') relancer(400); });
  remplir(zone, titrePage('Journaux'), h('p', { class: 'chapeau' }, 'Ce que vos machines ont noté, traduit en français. Seuls les événements utiles à la sécurité sont conservés.'), form, compte, resultat);
  await charger();
  return {};
}
