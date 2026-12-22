// La liste des alertes.

import { etiquette, h, icone, ilya, lien, lire, liste, onglets, pluriel, remplir, requete, STATUTS, titrePage, vide } from './outils.js';

const VUES = [['a_traiter', 'À traiter'], ['closes', 'Classées'], ['infos', 'Pour information'], ['toutes', 'Toutes']];
const RIEN = {
  a_traiter: ['Rien à traiter', 'Nexlog veille. Vous serez prévenu dès qu\'une chose demande votre avis.'],
  closes: ['Aucune alerte classée', 'Celles que vous aurez traitées se retrouveront ici.'],
  infos: ['Rien à signaler', 'Les faits sans gravité, gardés pour mémoire, s\'afficheront ici.'],
  toutes: ['Aucune alerte', 'Nexlog n\'a rien eu à vous dire pour l\'instant.'],
};

export const statut = (a) => {
  if (a.statut === 'info') return 'Gardé pour mémoire';
  if (a.statut === 'nouvelle' && a.reponse === 'non') return 'Transmise au prestataire';
  if (a.statut === 'nouvelle' && a.niveau === 1) return 'Attend votre réponse';
  if (a.statut === 'nouvelle') return 'À traiter';
  if (a.statut === 'en_cours') return `Prise en charge par ${a.assigne || 'un technicien'}`;
  if (a.statut === 'resolue' && a.reponse === 'oui') return 'Confirmée par vous';
  return STATUTS[a.statut];
};

export function ligne(a) {
  return h('li', null, lien(`/alertes/${a.id}`, { class: `ligne-alerte ${['vert', 'orange', 'rouge'][a.niveau]} ${['resolue', 'faux_positif'].includes(a.statut) ? 'close' : ''}` },
    etiquette(a.niveau),
    h('span', { class: 'corps' }, h('strong', null, a.titre),
      h('span', { class: 'discret' }, [liste(a.machines), a.comptes?.length > 0 && `compte ${liste(a.comptes.slice(0, 3))}`, a.evenements > 1 && pluriel(a.evenements, 'événement', 'événements')].filter(Boolean).join(', '))),
    h('span', { class: 'cote' }, h('span', null, ilya(a.dernier)), h('span', { class: 'discret' }, statut(a))),
    icone('droite', 20)));
}

export async function afficher(zone, _, ctx) {
  const q = new URLSearchParams(location.search);
  const f = { vue: q.get('vue') || 'a_traiter', q: q.get('q') || '', machine: q.get('machine') || '' };
  const machines = f.machine ? (await lire('/api/machines')).machines : [];
  const nomMachine = machines.find((m) => String(m.id) === f.machine);
  const resultat = h('div', { class: 'resultat' });
  const tete = h('div');
  let dernier = '';
  let page = [];
  let suite = false;

  async function charger(avant) {
    const d = await lire(`/api/alertes${requete({ ...f, avant })}`);
    const cle = JSON.stringify([d, avant]);
    if (cle === dernier) return;
    dernier = cle;
    page = avant ? page.concat(d.alertes) : d.alertes;
    suite = d.suite;
    remplir(tete, onglets('Choisir les alertes', VUES.map(([v, t]) => [`/alertes${requete({ vue: v === 'a_traiter' ? '' : v, q: f.q, machine: f.machine })}`, t, v === 'a_traiter' ? d.compteurs.a_traiter : 0]), `/alertes${requete({ vue: f.vue === 'a_traiter' ? '' : f.vue, q: f.q, machine: f.machine })}`));
    if (page.length === 0) {
      remplir(resultat, f.q || f.machine ? h('div', { class: 'vide' }, h('h2', null, 'Aucun résultat'), h('p', null, 'Essayez un autre mot, ou regardez dans « Toutes ».')) : vide(...RIEN[f.vue]));
      return;
    }
    remplir(resultat, h('ul', { class: 'liste-alertes' }, page.map(ligne)),
      suite && h('button', { type: 'button', class: 'bouton clair', onclick: (e) => { e.target.disabled = true; charger(page[page.length - 1].dernier); } }, 'Voir les précédentes'));
  }

  const recherche = h('form', { class: 'recherche', role: 'search' }, icone('recherche', 18),
    h('input', { type: 'search', name: 'q', placeholder: 'Chercher un titre, un compte, une adresse', 'aria-label': 'Chercher dans les alertes', value: f.q }));
  recherche.addEventListener('submit', (e) => {
    e.preventDefault();
    const v = recherche.elements.q.value.trim();
    ctx.aller(`/alertes${requete({ vue: v && f.vue === 'a_traiter' ? 'toutes' : f.vue, q: v, machine: f.machine })}`);
  });
  remplir(zone, titrePage('Alertes'), h('div', { class: 'barre' }, tete, recherche),
    nomMachine && h('p', { class: 'filtre-actif' }, `Seulement ${nomMachine.surnom || nomMachine.nom}. `, lien(`/alertes${requete({ vue: f.vue })}`, { class: 'lien' }, 'Voir toutes les machines')),
    resultat);
  await charger();
  return { rafraichir: () => (page.length > 60 ? undefined : charger()) };
}
