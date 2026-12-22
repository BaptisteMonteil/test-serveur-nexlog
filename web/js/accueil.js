// Accueil : est-ce que tout va bien, et que dois-je faire ?

import { aussi, repondreA } from './alerte.js';
import { agir, api, bouton, champ, dialogue, etiquette, formulaire, h, icone, ilya, jusquAu, lien, lire, liste, mot, nombre, nox, octets, pluriel, quand, remplir, svg, titrePage } from './outils.js';

// ───────────── Bandeau de situation ─────────────

function bandeau(s, ctx) {
  const m = s.machines;
  let titre, texte, humeur, etat;
  if (m.total === 0) {
    [titre, texte, humeur, etat] = ['Prêt à veiller.', 'Il ne manque plus qu\'une chose : dire à Nexlog quels ordinateurs surveiller.', 'veille', null];
  } else if (s.situation === 'urgent') {
    [titre, humeur, etat] = [s.rouges > 1 ? `${s.rouges} alertes urgentes.` : 'Une alerte urgente.', 'alerte', etiquette(2)];
    texte = 'Ouvrez-la et suivez les gestes indiqués, dans l\'ordre.';
  } else if (s.situation === 'question') {
    [titre, humeur, etat] = [s.oranges > 1 ? `${s.oranges} questions pour vous.` : 'Une question pour vous.', 'question', etiquette(1)];
    texte = `Répondre prend dix secondes. Si vous ne savez pas, dites\u2011le${s.prestataire_joignable ? ' : votre prestataire prendra le relais.' : '.'}`;
  } else {
    [titre, texte, humeur, etat] = ['Tout est calme.', `Nexlog surveille ${m.total > 1 ? `vos ${nombre(m.total)} machines` : 'votre machine'}. Vous n'avez rien à faire.`, 'veille', etiquette(0, 'Rien à signaler')];
  }
  const suite = m.total === 0 && ctx.technicien ? lien('/machines?ajouter=1', { class: 'bouton blanc' }, icone('plus', 18), 'Ajouter une première machine') : null;
  return h('section', { class: `bandeau b-${s.situation}`, 'aria-live': 'polite' }, h('div', null, etat, h('p', { class: 'geant' }, titre), h('p', null, texte), suite), nox(humeur, 230));
}

// ───────────── Alertes à traiter ─────────────

const questions = new Map();

function carteAlerte(a, ctx) {
  const cle = `${a.id} ${a.dernier} ${a.signaux}`;
  const poser = a.niveau === 1 && !a.reponse;
  const zone = h('div', { class: 'question-bloc' });
  const boutons = h('div', { class: 'actions gauche' });
  const lienDetail = lien(`/alertes/${a.id}`, { class: a.niveau === 2 ? 'bouton nuit' : 'bouton lien' }, a.niveau === 2 ? 'Voir que faire' : 'En savoir plus');
  // Les boutons n'apparaissent qu'avec la question : on répond à ce qu'on a lu.
  const montrer = (d) => {
    remplir(zone, h('p', { class: 'question' }, d.fiche.question), aussi(d));
    const repondre = (r) => (e) => agir(e, async () => { await repondreA(d, r); await ctx.rafraichir(); }, r === 'oui' ? 'Merci. Nexlog s\'en souviendra.' : d.contact.joignable ? 'Merci. Votre prestataire prend le relais.' : 'Merci. Parlez\u2011en à votre prestataire.');
    remplir(boutons, bouton('Oui, c\'est nous', 'nuit', repondre('oui')), bouton('Non, je ne sais pas', 'vif', repondre('non')), lienDetail);
  };
  remplir(boutons, a.reponse === 'non' && h('span', { class: 'discret' }, `Vous avez répondu « Non, je ne sais pas ». ${ctx.synthese.prestataire_joignable ? 'Votre prestataire est prévenu.' : 'Appelez votre prestataire : Nexlog n\'a pas son adresse.'}`), lienDetail);
  if (poser && questions.has(cle)) montrer(questions.get(cle));
  else if (poser) lire(`/api/alertes/${a.id}`).then((d) => { questions.set(cle, d); montrer(d); }).catch(() => {});
  return h('article', { class: `carte alerte ${a.niveau === 2 ? 'rouge' : 'orange'}` },
    h('div', { class: 'alerte-tete' }, etiquette(a.niveau), h('span', { class: 'discret' }, `${liste(a.machines)}, ${ilya(a.dernier)}`)),
    h('h3', null, lien(`/alertes/${a.id}`, null, a.titre)),
    poser && zone, boutons);
}

// ───────────── Le champ de points ─────────────

const COLONNES = 40;
const LIGNES = 8;

/** Arrondi lisible : 1, 2, 5, 10, 20, 50… */
function parPoint(n, max) {
  let p = 1;
  for (let i = 0; n / p > max; i++) p *= i % 3 === 1 ? 2.5 : 2;
  return p;
}

/**
 * Une foule de points clairs, quelques bleus, un ou deux orange : tous vos logs,
 * une alerte claire. Les positions ne changent pas d'un affichage à l'autre.
 */
function points(e) {
  const total = COLONNES * LIGNES;
  const par = parPoint(e.recus, total);
  const clairs = Math.min(total, Math.ceil(e.recus / par));
  const verifies = Math.max(0, e.signaux - e.alertes);
  const parBleu = parPoint(verifies, 40);
  const bleus = Math.min(Math.ceil(verifies / parBleu), Math.max(0, clairs - 1));
  const oranges = Math.min(e.alertes, 24, Math.max(0, clairs - bleus));
  const lignes = Math.max(3, Math.ceil(clairs / COLONNES));
  const ordre = Array.from({ length: clairs }, (_, i) => [((i + 1) * 7919) % 10007, i]).sort((a, b) => a[0] - b[0]).map((x) => x[1]);
  const couleur = new Map();
  ordre.slice(0, oranges).forEach((i) => couleur.set(i, 'orange'));
  ordre.slice(oranges, oranges + bleus).forEach((i) => couleur.set(i, 'bleu'));
  const s = svg('svg', { viewBox: `0 0 ${COLONNES * 15} ${lignes * 15}`, class: 'points', role: 'img', 'aria-label': `${nombre(e.recus)} événements lus, ${nombre(verifies)} comportements vérifiés, ${nombre(e.alertes)} alertes` });
  for (let i = 0; i < clairs; i++) {
    const c = couleur.get(i);
    s.append(svg('circle', { cx: (i % COLONNES) * 15 + 7.5, cy: Math.floor(i / COLONNES) * 15 + 7.5, r: c === 'orange' ? 5.5 : c ? 4 : 3, class: c || 'clair' }));
  }
  const cle = (classe, t) => h('li', null, h('span', { class: `cle-point ${classe}` }), t);
  return [s, h('ul', { class: 'legende' },
    cle('clair', par > 1 ? `environ ${nombre(par)} événements lus` : 'un événement lu'),
    verifies > 0 && cle('bleu', parBleu > 1 ? `environ ${nombre(parBleu)} comportements vérifiés` : 'un comportement vérifié'),
    e.alertes > 0 && cle('orange', 'une alerte'))];
}

function travail(s, choix, changer, ctx) {
  const e = s.entonnoir[choix];
  return h('section', { class: 'carte travail' },
    h('div', { class: 'carte-tete' }, h('h2', null, 'Ce que Nexlog a fait pour vous'),
      h('div', { class: 'bascule', role: 'group', 'aria-label': 'Période' }, [['jour', '24 heures'], ['semaine', '7 jours']].map(([v, t]) => h('button', { type: 'button', 'aria-pressed': String(v === choix), onclick: () => changer(v) }, t)))),
    e.recus === 0
      ? h('p', { class: 'chapeau' }, 'Aucun événement reçu sur cette période.')
      : [h('p', { class: 'constat' }, h('strong', null, nombre(e.recus)), ' ', mot('evenement', e.recus > 1 ? 'événements' : 'événement'), e.recus > 1 ? ' lus, ' : ' lu, ', h('strong', null, nombre(e.alertes)), e.alertes > 1 ? ' alertes.' : ' alerte.'),
        points(e),
        h('p', { class: 'discret' }, e.signaux === 0 ? 'Rien d\'inhabituel n\'a été repéré.' : [`Nexlog a vérifié ${pluriel(e.signaux, 'comportement inhabituel', 'comportements inhabituels')}. `, e.alertes === 0 ? 'Aucun ne méritait de vous déranger. ' : 'Les autres n\'appelaient aucune action. ', ctx.technicien && lien('/detection/ecartes', { class: 'lien' }, 'Voir ce qui a été écarté')])]);
}

// ───────────── Quatorze jours ─────────────

function quinzaine(jours) {
  const lettre = ['D', 'L', 'M', 'M', 'J', 'V', 'S'];
  const max = Math.max(3, ...jours.map((j) => Math.min(6, j.rouges + j.oranges)));
  return h('section', { class: 'carte' }, h('h2', null, 'Les 14 derniers jours'),
    h('ol', { class: 'quinzaine', style: { '--max': max } }, jours.map((j, i) => {
      const d = new Date(`${j.jour}T12:00:00`);
      const n = j.rouges + j.oranges;
      const info = [n === 0 ? 'aucune alerte' : liste([j.rouges > 0 && pluriel(j.rouges, 'alerte urgente', 'alertes urgentes'), j.oranges > 0 && pluriel(j.oranges, 'question', 'questions')].filter(Boolean)), pluriel(j.recus, 'événement lu', 'événements lus')].join(', ');
      const pile = [...Array(j.rouges).fill('rouge'), ...Array(j.oranges).fill('orange')];
      return h('li', { tabindex: 0, 'data-info': `${quand(d.getTime(), false)} : ${info}`, 'aria-label': `${quand(d.getTime(), false)} : ${info}`, class: i === jours.length - 1 ? 'auj' : i > 10 ? 'fin' : i < 3 ? 'debut' : null },
        h('span', { class: 'tas' }, n > 6 && h('small', null, `+${n - 5}`), pile.slice(0, n > 6 ? 5 : 6).map((c) => h('i', { class: c }))),
        h('span', { class: 'jour' }, lettre[d.getDay()]), h('span', { class: 'num' }, d.getDate()));
    })),
    h('ul', { class: 'legende' }, h('li', null, h('span', { class: 'cle-point orange' }), 'une question'), h('li', null, h('span', { class: 'cle-point rouge' }), 'une alerte urgente')));
}

// ───────────── Machines ─────────────

function parc(s, ctx) {
  const m = s.machines;
  const lignes = [['active', 'coche', 'allumée en ce moment', 'allumées en ce moment'], ['eteinte', 'eteinte', 'éteinte', 'éteintes'], ['absente', 'lune', 'pas vue récemment', 'pas vues récemment']];
  return h('section', { class: 'carte parc' }, h('h2', null, 'Vos machines'),
    h('p', { class: 'constat' }, h('strong', null, nombre(m.total)), m.total > 1 ? ' surveillées' : ' surveillée'),
    h('ul', { class: 'etats' }, lignes.filter(([c]) => m[c] > 0).map(([c, d, un, pl]) => h('li', { class: c }, icone(d, 18), `${nombre(m[c])} ${m[c] > 1 ? pl : un}`))),
    s.machines_a_voir.length > 0 && h('ul', { class: 'a-voir' }, s.machines_a_voir.map((x) => h('li', null, icone('alerte', 18), h('span', null, h('strong', null, x.nom), h('br'), x.phrase)))),
    h('div', { class: 'actions gauche' }, lien('/machines', { class: 'bouton lien' }, 'Voir les machines'), ctx.technicien && lien('/machines?ajouter=1', { class: 'bouton lien' }, 'En ajouter')));
}

// ───────────── Intervention ─────────────

export function intervenir(ctx) {
  dialogue('Je vais intervenir', (fermer) => {
    const machine = h('div', null, champ('machine', 'Sur quelle machine ?', { choix: [['', 'Toutes les machines']] }));
    lire('/api/machines').then((d) => machine.querySelector('select').append(...d.machines.map((m) => h('option', { value: m.id }, m.surnom || m.nom)))).catch(() => {});
    return [
      h('p', null, 'Vous installez un logiciel, créez des comptes, changez des réglages ? Prévenez Nexlog : il notera tout, mais ne vous alertera pas pour cela. Les signes d\'attaque les plus graves restent signalés.'),
      formulaire([
        machine,
        champ('heures', 'Pendant combien de temps ?', { choix: [['1', '1 heure'], ['2', '2 heures'], ['4', '4 heures'], ['8', 'La journée (8 heures)']], valeur: '2' }),
        champ('motif', 'Que faites-vous ?', { facultatif: true, exemple: 'Mise à jour du logiciel de comptabilité', max: 200 }),
      ], 'Commencer', async (v) => {
        await api('POST', '/api/interventions', { machine: v.machine ? Number(v.machine) : null, heures: Number(v.heures), motif: v.motif });
        fermer();
        await ctx.rafraichir();
      }, { avant: bouton('Annuler', 'clair', fermer) }),
    ];
  });
}

const bandeIntervention = (s, ctx) => h('div', { class: 'bande' }, icone('outils', 20), h('span', null, `${s.intervention.motif}, jusqu'à ${quand(s.intervention.expire).replace('aujourd\'hui à ', '')}. Les changements ordinaires ne déclenchent pas d'alerte.`),
  ctx.technicien && bouton('Terminer maintenant', 'lien', (e) => agir(e, async () => {
    const d = await lire('/api/exceptions');
    for (const x of d.exceptions.filter((x) => x.genre === 'intervention')) await api('DELETE', `/api/exceptions/${x.id}`);
    await ctx.rafraichir();
  }, 'Surveillance normale rétablie')));

// ───────────── Page ─────────────

export async function afficher(zone, _, ctx) {
  let choix = 'jour';
  let dernier = '';
  function dessiner(force) {
    const s = ctx.synthese;
    // Ne redessiner que si quelque chose a changé : pas de scintillement.
    const { systeme, ...utile } = s;
    const empreinte = JSON.stringify([utile, choix, Math.floor(Date.now() / 60000)]);
    if (!force && empreinte === dernier) return;
    dernier = empreinte;
    remplir(zone,
      titrePage(`Bonjour ${ctx.moi.nom.split(' ')[0]}`, ctx.technicien && s.machines.total > 0 && !s.intervention && bouton('Je vais intervenir', 'clair', () => intervenir(ctx), { icone: 'outils', titre: 'Éviter les alertes pendant vos travaux' })),
      s.intervention && bandeIntervention(s, ctx),
      bandeau(s, ctx),
      s.alertes.length > 0 && h('section', { class: 'a-traiter' }, h('h2', { class: 'hors-ecran' }, 'À traiter'), s.alertes.map((a) => carteAlerte(a, ctx)),
        s.rouges + s.oranges > s.alertes.length && lien('/alertes', { class: 'bouton clair' }, `Voir les ${s.rouges + s.oranges} alertes`)),
      s.machines.total > 0 && [
        s.apprentissage && h('div', { class: 'bande douce' }, icone('info', 20), h('span', null, `Nexlog apprend ce qui est `, mot('habitude', 'habituel'), ` chez vous ${jusquAu(s.apprentissage)}. D'ici là, ce qui est seulement nouveau pèse moins ; les vrais signes d'attaque sont signalés dès maintenant.`)),
        h('div', { class: 'deux-tiers' }, travail(s, choix, (v) => { choix = v; dessiner(true); }, ctx), parc(s, ctx)),
        quinzaine(s.jours),
      ],
      ctx.technicien && h('p', { class: 'sante' }, icone('serveur', 16),
        `Serveur Nexlog : ${octets(s.systeme.memoire_ko * 1024)} de mémoire, ${octets(s.systeme.base_octets)} de données${s.systeme.disque_total ? `, ${octets(s.systeme.disque_libre)} libres sur le disque` : ''}. `,
        !s.systeme.courriel && ['Les e-mails ne sont pas encore réglés. ', lien('/reglages/courriels', { class: 'lien' }, 'Les régler')],
        s.systeme.erreurs_courriel > 0 && ['Des e-mails n\'ont pas pu partir. ', lien('/reglages/courriels', { class: 'lien' }, 'Vérifier')]));
  }
  dessiner(true);
  return { rafraichir: () => dessiner(false), titre: 'Accueil' };
}

