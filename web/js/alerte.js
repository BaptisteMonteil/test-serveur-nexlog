// Une alerte : ce qui s'est passé, pourquoi c'est important, que faire. Le
// dossier technique est sur la même page, plus bas, pour celui qui intervient.

import { statut } from './alertes.js';
import { agir, api, bouton, champ, copier, dialogue, etiquette, formulaire, h, horodatage, icone, interrupteur, lien, lire, liste, mot, nox, quand, remplir, souvenir, titrePage } from './outils.js';

const ouverte = (a) => ['nouvelle', 'en_cours'].includes(a.statut);

// ───────────── Pour tout le monde ─────────────

/** Tout ce que la réponse recouvre, et pas seulement le fait principal. */
export const aussi = (d) => d.aussi.length > 0 && h('div', { class: 'aussi' },
  h('p', null, 'Au même moment, Nexlog a aussi relevé :'), h('ul', null, d.aussi.map((t) => h('li', null, t))), h('p', null, 'Répondez « Oui » seulement si tout cela vient de vous.'));

/** `vus` : le serveur refuse un « Oui » qui couvrirait un fait arrivé depuis l'affichage. */
export const repondreA = (d, reponse) => api('POST', `/api/alertes/${d.alerte.id}/reponse`, { reponse, vus: d.vus });

function question(d, ctx) {
  const a = d.alerte;
  if (a.niveau !== 1 || !ouverte(a) || !d.fiche.question) return null;
  if (a.reponse === 'non') return h('section', { class: 'carte question-carte' }, h('p', { class: 'grand' }, icone('coche', 22), ' Vous avez répondu « Non, je ne sais pas ».'), h('p', { class: 'discret' }, d.contact.joignable ? `${d.contact.nom || 'Votre prestataire'} reçoit le dossier complet.` : 'Nexlog n\'a pas l\'adresse de votre prestataire : appelez\u2011le et montrez\u2011lui cette page.'));
  const repondre = (r) => (e) => agir(e, async () => { await repondreA(d, r); await ctx.recharger(); }, r === 'oui' ? 'Merci. Nexlog s\'en souviendra.' : d.contact.joignable ? 'Merci. Votre prestataire prend le relais.' : 'Merci. Parlez\u2011en à votre prestataire.');
  return h('section', { class: 'carte question-carte' }, nox('question', 150),
    h('div', null, h('h2', null, d.fiche.question), aussi(d),
      h('div', { class: 'actions gauche' }, bouton('Oui, c\'est nous', 'nuit', repondre('oui')), bouton('Non, je ne sais pas', 'vif', repondre('non'))),
      h('p', { class: 'discret' }, '« Oui » classe l\'alerte, et Nexlog ne vous reposera pas la même question.')));
}

function explications(d) {
  const f = d.fiche;
  const tel = d.contact.telephone;
  return h('section', { class: 'carte fiche' },
    f.passe && [h('h2', null, 'Que s\'est-il passé ?'), h('p', null, f.passe)],
    f.pourquoi && [h('h2', null, 'Pourquoi c\'est important ?'), h('p', null, f.pourquoi)],
    f.gestes?.length > 0 && [h('h2', null, 'Que faire maintenant ?'), h('ol', { class: 'gestes' }, f.gestes.map((g) => h('li', null, g)))],
    f.expert && [h('h2', null, 'Quand appeler un expert ?'), h('p', null, f.expert),
      (d.contact.nom || tel) && h('p', { class: 'contact' }, icone('telephone', 20), h('span', null, d.contact.nom || 'Votre prestataire', tel && [' : ', h('a', { href: `tel:${tel.replace(/[^+\d]/g, '')}` }, tel)]))]);
}

// ───────────── Décider ─────────────

function classerNormale(d, ctx) {
  const a = d.alerte;
  dialogue('C\'était normal', (fermer) => [
    h('p', null, 'Nexlog classe l\'alerte et retient ce comportement comme habituel. Voulez-vous aussi qu\'il ne vous en parle plus ?'),
    formulaire([
      champ('commentaire', 'Pourquoi était-ce normal ?', { type: 'long', lignes: 2, max: 1000, facultatif: true, exemple: 'Sauvegarde lancée par le nouveau logiciel' }),
      h('fieldset', null, h('legend', null, 'Ne plus alerter quand il s\'agit…'),
        interrupteur('machine', `de ${a.machines.length > 1 ? 'ces machines' : 'cette machine'}`, true, { aide: liste(a.machines) }),
        a.comptes.length > 0 && interrupteur('compte', `${a.comptes.length > 1 ? 'de ces comptes' : 'de ce compte'}`, true, { aide: liste(a.comptes) }),
        a.ips.length > 0 && interrupteur('ip', `${a.ips.length > 1 ? 'de ces adresses' : 'de cette adresse'}`, true, { aide: liste(a.ips) }),
        h('p', { class: 'aide' }, 'Les critères cochés doivent tous être réunis. Moins vous en cochez, plus l\'exception est large.')),
      champ('jours', 'Pendant', { choix: [['-1', 'Aucune exception, classer seulement'], ['30', '30 jours'], ['180', '6 mois'], ['0', 'Toujours']], valeur: a.niveau === 2 ? '-1' : '30', aide: a.niveau === 2 ? 'Cette alerte était urgente : ne créez une exception que si vous êtes certain de ce qui l\'a provoquée.' : null }),
    ], 'Classer', async (v) => {
      const exception = v.jours === '-1' ? null : { machine: !!v.machine, compte: !!v.compte, ip: !!v.ip, jours: Number(v.jours) };
      if (exception && !exception.machine && !exception.compte && !exception.ip) throw new Error('Cochez au moins un critère, sinon plus aucune alerte de ce type ne passerait.');
      await api('POST', `/api/alertes/${a.id}/statut`, { statut: 'faux_positif', commentaire: v.commentaire, exception });
      fermer();
      await ctx.recharger();
    }, { avant: bouton('Annuler', 'clair', fermer) }),
  ]);
}

function classerResolue(d, ctx) {
  dialogue('Alerte résolue', (fermer) => formulaire([
    champ('commentaire', 'Qu\'avez-vous fait ?', { type: 'long', max: 1000, facultatif: true, aide: 'Cette trace sert de preuve si l\'on vous demande comment l\'incident a été traité.' }),
  ], 'Marquer comme résolue', async (v) => {
    await api('POST', `/api/alertes/${d.alerte.id}/statut`, { statut: 'resolue', commentaire: v.commentaire });
    fermer();
    await ctx.recharger();
  }, { avant: bouton('Annuler', 'clair', fermer) }));
}

const GENRES = { statut: 'reglages', reponse: 'question', note: 'crayon', creation: 'cloche', courriel: 'courriel' };

function suivi(d, ctx) {
  const a = d.alerte;
  const passer = (s, texte) => (e) => agir(e, async () => { await api('POST', `/api/alertes/${a.id}/statut`, { statut: s }); await ctx.recharger(); }, texte);
  const note = formulaire([champ('texte', 'Ajouter une note', { type: 'long', lignes: 2, max: 2000, requis: true })], 'Ajouter', async (v) => {
    await api('POST', `/api/alertes/${a.id}/note`, v);
    await ctx.recharger();
  }, { genre: 'clair' });
  const lignes = [
    ...d.suivi.map((s) => ({ ts: s.ts, icone: GENRES[s.genre] || 'info', texte: s.texte, auteur: s.genre === 'note' ? s.auteur : '' })),
    ...d.courriels.map((c) => ({
      ts: c.envoye || c.prevu, icone: 'courriel',
      texte: c.envoye ? `E-mail envoyé à ${c.destinataire}` : c.erreur ? `E-mail pour ${c.destinataire} pas encore parti : ${c.erreur}` : d.envoi_regle ? `E-mail prévu pour ${c.destinataire}` : `E-mail en attente pour ${c.destinataire} : l'envoi n'est pas réglé`,
    })),
  ].sort((x, y) => x.ts - y.ts);
  return h('aside', { class: 'carte suivi' },
    h('h2', null, 'Suivi'),
    h('p', { class: 'etat-suivi' }, statut(a), a.cloture_par && h('span', { class: 'discret' }, ` (${a.cloture_par}, ${quand(a.close)})`)),
    ctx.technicien && a.statut !== 'info' && h('div', { class: 'actions pile' },
      ouverte(a) && a.statut === 'nouvelle' && bouton('Je m\'en occupe', 'nuit', passer('en_cours', 'Alerte prise en charge')),
      ouverte(a) && bouton('C\'est résolu', a.statut === 'nouvelle' ? 'clair' : 'nuit', () => classerResolue(d, ctx)),
      ouverte(a) && bouton('C\'était normal', 'clair', () => classerNormale(d, ctx)),
      !ouverte(a) && bouton('Rouvrir', 'clair', passer('nouvelle', 'Alerte rouverte'))),
    lignes.length > 0 && h('ol', { class: 'fil' }, lignes.map((l) => h('li', null, icone(l.icone, 16), h('div', null, h('p', null, l.auteur && h('strong', null, `${l.auteur} : `), l.texte), h('time', { class: 'discret' }, quand(l.ts)))))),
    note);
}

// ───────────── Pour le technicien ─────────────

/** L'échelle du score : où se placent les seuils, et ce qui y a mené. */
function niveau(s) {
  const n = Math.max(0, Math.min(100, s.score));
  return h('div', { class: 'niveau' },
    h('div', { class: 'jauge', role: 'img', 'aria-label': `Score ${s.score} sur 100` },
      h('div', { class: 'jauge-fond' }, h('i', { class: 'vert' }), h('i', { class: 'orange' }), h('i', { class: 'rouge' })),
      h('span', { class: 'jauge-index', style: { left: `${n}%` } }, String(s.score))),
    h('div', { class: 'jauge-seuils', 'aria-hidden': 'true' }, h('span', null, 'information'), h('span', null, 'question'), h('span', null, 'urgent')),
    h('ul', { class: 'facteurs' },
      h('li', null, h('b', null, String(s.base)), h('span', null, 'Gravité habituelle de ce type de fait')),
      s.facteurs.map((f) => h('li', { class: f.points > 0 ? 'plus' : 'moins' }, h('b', null, f.points > 0 ? `+${f.points}` : `\u2212${Math.abs(f.points)}`), h('span', null, f.texte)))));
}

function brut(e) {
  const t = typeof e.brut === 'string' ? e.brut : Object.entries(e.brut).map(([c, v]) => `${c.padEnd(22)} ${v}`).join('\n');
  return h('pre', { brut: true, tabindex: 0 }, `${e.origine}${e.code ? `, événement ${e.code}` : ''}\n${t}`);
}

/** Une ligne de journal, dépliable jusqu'au texte d'origine. */
export const evenement = (e, avecMachine) =>
  h('details', { class: `evenement ${e.famille}` }, h('summary', null, h('time', null, horodatage(e.ts)), avecMachine && h('span', { class: 'ou' }, e.machine), h('span', { class: 'phrase' }, e.phrase)), brut(e));

/** Texte prêt à coller dans un ticket. */
function enTexte(d) {
  const a = d.alerte;
  const l = [
    `NEXLOG, alerte n° ${a.id} : ${a.titre}`,
    `Niveau : ${['information', 'orange', 'rouge'][a.niveau]} (${a.score}/100)`,
    `Machines : ${a.machines.join(', ')}`, a.comptes.length && `Comptes : ${a.comptes.join(', ')}`, a.ips.length && `Adresses : ${a.ips.join(', ')}`,
    `Du ${horodatage(a.premier)} au ${horodatage(a.dernier)}`, '', d.technique.resume, '',
    'Vérifications conseillées :', ...d.technique.verifications.map((v, i) => `${i + 1}. ${v}`), '',
    'Règles déclenchées :', ...d.signaux.map((s) => `- ${s.regle} ${s.nom_technique} (${s.score}/100, ${s.nombre} fois)${s.mitre.length ? ` [${s.mitre.join(', ')}]` : ''}`), '',
    'Chronologie :', ...d.evenements.map((e) => `${horodatage(e.ts)}  ${e.machine}  ${e.phrase}`),
  ];
  return l.filter((x) => x !== false && x !== 0 && x !== undefined).join('\n');
}

function technique(d, ctx) {
  const a = d.alerte;
  const t = d.technique;
  const det = h('details', { class: 'carte technique' },
    h('summary', null, h('h2', null, 'Dossier technique'), h('span', { class: 'discret' }, 'Pour votre prestataire'), icone('bas', 22)),
    h('dl', { class: 'faits' },
      h('div', null, h('dt', null, a.machines.length > 1 ? 'Machines' : 'Machine'), h('dd', null, liste(a.machines))),
      a.comptes.length > 0 && h('div', null, h('dt', null, a.comptes.length > 1 ? 'Comptes' : 'Compte'), h('dd', { brut: true }, a.comptes.join(', '))),
      a.ips.length > 0 && h('div', null, h('dt', null, a.ips.length > 1 ? 'Adresses' : 'Adresse'), h('dd', { brut: true }, a.ips.join(', '))),
      h('div', null, h('dt', null, 'Période'), h('dd', null, a.premier === a.dernier ? quand(a.premier) : `${horodatage(a.premier)} au ${horodatage(a.dernier)}`)),
      a.etapes.length > 1 && h('div', null, h('dt', null, 'Étapes observées'), h('dd', null, a.etapes.join(', ')))),
    t.resume && h('p', null, t.resume),
    t.verifications.length > 0 && [h('h3', null, 'Vérifications conseillées'), h('ol', { class: 'verifications' }, t.verifications.map((v) => h('li', null, v)))],
    h('h3', null, d.signaux.length > 1 ? `Pourquoi ce niveau ? ${d.signaux.length} signaux réunis` : 'Pourquoi ce niveau ?'),
    h('div', { class: 'signaux' }, d.signaux.map((s) => h('div', { class: 'signal' },
      h('p', null, h('strong', null, s.nom_technique || s.titre), h('span', { class: 'discret' }, ` ${s.regle}${s.nombre > 1 ? `, ${s.nombre} fois` : ''}${s.machine && a.machines.length > 1 ? `, ${s.machine}` : ''}`)),
      niveau(s),
      h('p', { class: 'discret' }, 'Étape : ', s.tactique, s.mitre.length > 0 && ['. ', mot('mitre', 'MITRE ATT&CK'), ' : ', s.mitre.map((m, i) => [i > 0 && ', ', h('a', { href: `https://attack.mitre.org/techniques/${m.replace('.', '/')}/`, target: '_blank', rel: 'noreferrer', class: 'lien' }, m)])])))),
    h('h3', null, 'Chronologie'),
    h('div', { class: 'chronologie' }, d.evenements.length ? d.evenements.map((e) => evenement(e, a.machines.length > 1)) : h('p', { class: 'discret' }, 'Les événements de cette alerte ont été archivés.')),
    d.faux_positifs.length > 0 && [h('h3', null, 'Fausses alertes connues'), h('ul', null, d.faux_positifs.map((x) => h('li', null, x)))],
    d.iso.length > 0 && h('p', { class: 'discret' }, `Mesures ISO/IEC 27001:2022 (annexe A) concernées : ${d.iso.join(', ')}`),
    h('div', { class: 'actions gauche' },
      bouton('Copier le dossier', 'clair', (e) => copier(enTexte(d), e.currentTarget), { icone: 'copier' }),
      a.agents.length === 1 && ctx.technicien && lien(`/journaux?machine=${a.agents[0]}&autour=${a.dernier}`, { class: 'bouton lien' }, 'Voir les journaux autour de cette heure')));
  det.open = souvenir.lire('technique', ctx.technicien ? 'oui' : 'non') === 'oui';
  det.addEventListener('toggle', () => souvenir.noter('technique', det.open ? 'oui' : 'non'));
  return det;
}

// ───────────── Page ─────────────

export async function afficher(zone, [id], ctx) {
  let dernier = '';
  async function dessiner() {
    const d = await lire(`/api/alertes/${id}`);
    const cle = JSON.stringify(d);
    if (cle === dernier) return;
    dernier = cle;
    const a = d.alerte;
    remplir(zone,
      lien('/alertes', { class: 'retour' }, icone('retour', 18), 'Toutes les alertes'),
      h('div', { class: 'alerte-titre' }, etiquette(a.niveau), h('span', { class: 'discret' }, `n° ${a.id}, ${quand(a.dernier)}`)),
      titrePage(d.fiche.titre || a.titre),
      h('div', { class: 'deux-tiers large' },
        h('div', { class: 'colonne' }, question(d, ctx), explications(d), technique(d, ctx)),
        suivi(d, ctx)));
  }
  await dessiner();
  // Ne rien refermer ni effacer : une ligne dépliée, une note commencée.
  const occupe = () => zone.querySelector('.evenement[open], .definition') || [...zone.querySelectorAll('textarea')].some((t) => t.value.trim());
  return { rafraichir: () => (occupe() ? undefined : dessiner()) };
}
