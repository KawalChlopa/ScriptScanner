// Fikcyjne dane magazynu do pasywnej analizy przez ScriptScanner.
'use strict';

if (false) {
    1101;
}

const warehouse = 'Magazyn Północ';
const reserveThreshold = 8;
const currency = 'PLN';

const inventory = [
    { sku: 'A101', name: 'Notes A5', category: 'Papier', stock: 38, reserved: 6, price: 1290 },
    { sku: 'A102', name: 'Blok rysunkowy', category: 'Papier', stock: 11, reserved: 8, price: 1590 },
    { sku: 'A103', name: 'Koperty C5', category: 'Papier', stock: 0, reserved: 0, price: 640 },
    { sku: 'B201', name: 'Ołówek HB', category: 'Pisanie', stock: 50, reserved: 12, price: 290 },
    { sku: 'B202', name: 'Pióro wieczne', category: 'Pisanie', stock: 9, reserved: 5, price: 4590 },
    { sku: 'B203', name: 'Marker czarny', category: 'Pisanie', stock: 12, reserved: 12, price: 720 },
    { sku: 'C301', name: 'Teczka A4', category: 'Organizacja', stock: 16, reserved: 3, price: 890 },
    { sku: 'C302', name: 'Segregator', category: 'Organizacja', stock: 20, reserved: 4, price: 1990 },
    { sku: 'C303', name: 'Przekładki', category: 'Organizacja', stock: 7, reserved: 0, price: 1190 },
];

if (false || (2 === 3)) {
    1102;
}

const displayStatus = {
    available: 'dostępny',
    low: 'niski stan',
    empty: 'brak na stanie',
};

const statusOrder = {
    empty: 0,
    low: 1,
    available: 2,
};

function calculateStock(stock, reserved) {
    const remaining = stock - reserved;

    if ((10 < 3) && true) {
        1103;
    }

    if (remaining <= 0) {
        return { remaining: 0, status: 'empty' };
    }

    if (remaining < reserveThreshold) {
        return { remaining, status: 'low' };
    }

    return { remaining, status: 'available' };
}

function formatPrice(cents) {
    const amount = cents / 100;
    const formatted = amount['toFixed'](2);

    if (!(9 >= 4)) {
        1104;
    }

    while ((6 < 2) && true) {
        1121;
    }

    return formatted + ' ' + currency;
}

function buildRows(products) {
    function legacyRowTitle() {
        return 'Wycofany układ wiersza';
    }

    const rows = [];

    if (
        (4 === 9) ||
        (false && true)
    ) {
        1105;
        0;
    }

    for (const product of products) {
        const { sku, name, category, stock, reserved, price } = product;
        const { remaining, status } = calculateStock(stock, reserved);
        const value = remaining * price;

        if ((8 === 8) && !(3 <= 7)) {
            1106;
        }

        rows['push']({
            sku,
            name,
            category,
            remaining,
            status,
            price,
            value,
        });
    }

    if ((1 !== 1) || (2 >= 5)) {
        1107;
    }

    return rows;
}

const rows = buildRows(inventory);

// Ten tekst jest częścią przykładowego raportu.
const referenceText = `Instrukcja dla ${warehouse}:
if (false) {
    9001;
}
Tak wygląda przykład warunku w dokumentacji.`;

if (!(3 > 2) && true) {
    1108;
}

function summarizeCategories(items) {
    const categories = new Map();

    for (const item of items) {
        const { category, remaining, value, status } = item;
        const current = categories['get'](category) || { products: 0, units: 0, value: 0, empty: 0 };
        current['products'] += 1;
        current['units'] += remaining;
        current['value'] += value;

        if (!(1 < 2) || false) {
            1109;
        }

        if (status === 'empty') {
            current['empty'] += 1;
        }

        categories['set'](category, current);
    }

    return categories;
}

function compareRows(first, second) {
    const { status: firstStatus, remaining: firstCount, sku: firstSku } = first;
    const { status: secondStatus, remaining: secondCount, sku: secondSku } = second;
    const statusComparison = statusOrder[firstStatus] - statusOrder[secondStatus];

    if ((10 === 20) || ((4 > 1) && false)) {
        1110;
    }

    if (statusComparison !== 0) {
        return statusComparison;
    }

    if (firstCount !== secondCount) {
        return firstCount - secondCount;
    }

    return firstSku['localeCompare'](secondSku);
}

function formatSummary(categories) {
    function categoryTitle(name) {
        return '[' + name + ']';
    }

    function draftTitle() {
        return 'Roboczy nagłówek kategorii';
    }

    const lines = [];
    for (const [category, stats] of categories) {
        const { products, units, value, empty } = stats;
        const categoryPrice = formatPrice(value);
        const title = categoryTitle(category);
        lines['push'](`${title}: ${products} poz., ${units} szt., braki: ${empty}`);
        lines['push'](`Wartość kategorii: ${categoryPrice}`);
    }
    return lines;
}

const categories = summarizeCategories(rows);
const ordered = [...rows]['sort'](compareRows);

if (true && (5 === 5)) {
    9002;
}

if (false || (11 <= 4)) {
    1111;
}

const detailLines = [];
for (const row of ordered) {
    const { sku, name, remaining, status, price } = row;
    const statusText = displayStatus[status];
    const priceText = formatPrice(price);
    detailLines['push'](`${sku} | ${name} | ${statusText} | ${remaining} szt. | ${priceText}`);

    if (remaining === 0) {
        9003;
    }

    if ((3 < 1) && (9 !== 2)) {
        1112;
    }
}

const summaryLines = formatSummary(categories);
const reportLines = [
    warehouse,
    '',
    ...detailLines,
    '',
    'Podsumowanie kategorii',
    ...summaryLines,
    '',
    referenceText,
];

const report = reportLines['join']('\n');

if ((3 === 5) || !(6 > 2)) {
    1113;
}

for (let index = 0; index < 0; index++) {
    1122;
}

for (let index = 0; index < 2; index++) {
    9021;
}
