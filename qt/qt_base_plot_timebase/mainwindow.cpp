#include "mainwindow.h"
#include "ui_mainwindow.h"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QPushButton>
#include <QPlainTextEdit>
#include <QPainter>
#include <QPen>
#include <QBrush>
#include <QString>
#include <QRegularExpression>
#include <QDateTime>
#include <QPointF>
#include <QRectF>
#include <QFont>

// ===== ScatterPlotWidget =====

ScatterPlotWidget::ScatterPlotWidget(QWidget *parent)
    : QWidget(parent)
{
    setMinimumSize(400, 250);
}

void ScatterPlotWidget::setPoints(const QVector<QPair<qint64, int>> &points)
{
    m_points = points;
    update();
}

void ScatterPlotWidget::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.fillRect(rect(), Qt::white);

    // 绘图区域（底部留出更大边距给旋转后的 x 轴时间标签）
    const QRectF plotArea = rect().adjusted(60, 24, -24, -80);

    // 标题
    QFont titleFont = painter.font();
    titleFont.setPointSize(10);
    titleFont.setBold(true);
    painter.setFont(titleFont);
    painter.setPen(Qt::black);
    painter.drawText(QRectF(0, 2, width(), 20), Qt::AlignCenter,
                     QStringLiteral("时间戳散点图"));

    if (m_points.isEmpty()) {
        painter.setPen(Qt::gray);
        painter.drawText(rect(), Qt::AlignCenter,
                         QStringLiteral("粘贴时间戳后点击“绘制散点图”"));
        return;
    }

    // 计算 x / y 范围
    qint64 xMin = m_points.first().first;
    qint64 xMax = xMin;
    int yMin = m_points.first().second;
    int yMax = yMin;
    for (const auto &p : m_points) {
        if (p.first  < xMin) xMin = p.first;
        if (p.first  > xMax) xMax = p.first;
        if (p.second < yMin) yMin = p.second;
        if (p.second > yMax) yMax = p.second;
    }
    if (xMax == xMin) xMax = xMin + 1;
    if (yMax == yMin) yMax = yMin + 1;

    // 坐标轴
    painter.setPen(QPen(Qt::black, 1));
    painter.drawLine(plotArea.bottomLeft(), plotArea.bottomRight()); // x 轴
    painter.drawLine(plotArea.topLeft(),    plotArea.bottomLeft());  // y 轴

    // 散点
    painter.setPen(QPen(QColor(30, 80, 200)));
    painter.setBrush(QBrush(QColor(30, 80, 200)));
    for (const auto &p : m_points) {
        double xRatio = double(p.first  - xMin) / double(xMax - xMin);
        double yRatio = double(p.second - yMin) / double(yMax - yMin);
        double x = plotArea.left() + xRatio * plotArea.width();
        double y = plotArea.bottom() - yRatio * plotArea.height();
        painter.drawEllipse(QPointF(x, y), 5.0, 5.0);
    }

    // 刻度标签
    QFont smallFont = painter.font();
    smallFont.setPointSize(8);
    smallFont.setBold(false);
    painter.setFont(smallFont);
    painter.setPen(Qt::black);

    const QDateTime tMin = QDateTime::fromSecsSinceEpoch(xMin);
    const QDateTime tMax = QDateTime::fromSecsSinceEpoch(xMax);
    // 时间跨度超过 1 天时标签用 "MM-dd HH:mm"，否则用 "HH:mm:ss"
    const QString fmt = (xMax - xMin >= 86400)
                            ? QStringLiteral("MM-dd HH:mm")
                            : QStringLiteral("HH:mm:ss");

    // —— x 轴刻度（含刻度线 + 标签） ——
    const int xTicks = 10;                     // 刻度数量（含两端，9 等分）
    const double xStep = plotArea.width() / (xTicks - 1);
    for (int i = 0; i < xTicks; ++i) {
        const double x = plotArea.left() + i * xStep;
        // 刻度线（向轴下方延伸 4px），用正常坐标系绘制
        painter.drawLine(QPointF(x, plotArea.bottom()),
                         QPointF(x, plotArea.bottom() + 4));
        // 标签：平移到刻度点，再旋转 -45°，避免 10 个标签拥挤重叠
        const qint64 ts = xMin + (qint64)qRound(
            double(i) * double(xMax - xMin) / double(xTicks - 1));
        const QString label = QDateTime::fromSecsSinceEpoch(ts).toString(fmt);
        painter.save();
        painter.translate(x, plotArea.bottom() + 6);
        painter.rotate(-45.0);
        painter.drawText(QPointF(0, 0), label);
        painter.restore();
    }

    // —— y 轴刻度（含刻度线 + 标签） ——
    const int yTicks = 10;                     // 刻度数量（含两端，9 等分）
    const double yStep = plotArea.height() / (yTicks - 1);
    for (int i = 0; i < yTicks; ++i) {
        const double y = plotArea.bottom() - i * yStep;
        // 刻度线（向轴左侧延伸 4px）
        painter.drawLine(QPointF(plotArea.left() - 4, y),
                         QPointF(plotArea.left(), y));
        // 标签
        const int val = yMin + (int)qRound(
            double(i) * double(yMax - yMin) / double(yTicks - 1));
        const QRectF labelRect(4, y - 8, 52, 14);
        painter.drawText(labelRect, Qt::AlignRight | Qt::AlignVCenter,
                         QString::number(val));
    }
}

// ===== MainWindow =====

MainWindow::MainWindow(QWidget *parent) :
    QMainWindow(parent),
    ui(new Ui::MainWindow)
{
    ui->setupUi(this);
    setWindowTitle(QStringLiteral("时间戳散点图"));
    resize(760, 540);

    QWidget *central = new QWidget(this);
    setCentralWidget(central);

    QVBoxLayout *mainLayout = new QVBoxLayout(central);
    mainLayout->setContentsMargins(8, 8, 8, 8);
    mainLayout->setSpacing(6);

    // 输入窗口
    m_inputEdit = new QPlainTextEdit(central);
    m_inputEdit->setPlaceholderText(
        QStringLiteral("在此粘贴时间戳，每行一个或多个，格式：2026-07-31 22:26:03"));
    m_inputEdit->setMinimumHeight(130);
    mainLayout->addWidget(m_inputEdit);

    // 按钮
    QHBoxLayout *btnLayout = new QHBoxLayout();
    btnLayout->addStretch();
    QPushButton *drawBtn = new QPushButton(QStringLiteral("绘制散点图"), central);
    drawBtn->setMinimumWidth(120);
    btnLayout->addWidget(drawBtn);
    btnLayout->addStretch();
    mainLayout->addLayout(btnLayout);

    // 散点图区域
    m_plotWidget = new ScatterPlotWidget(central);
    mainLayout->addWidget(m_plotWidget, 1);

    connect(drawBtn, &QPushButton::clicked, this, &MainWindow::onDrawClicked);
}

MainWindow::~MainWindow()
{
    delete ui;
}

void MainWindow::onDrawClicked()
{
    const QString text = m_inputEdit->toPlainText();

    // 用正则从文本中提取所有 "yyyy-MM-dd HH:mm:ss" 时间戳
    static const QRegularExpression re(
        QStringLiteral("(\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2})"));

    QVector<QPair<qint64, int>> points;
    int index = 1;

    auto it = re.globalMatch(text);
    while (it.hasNext()) {
        const QString s = it.next().captured(1);
        const QDateTime dt = QDateTime::fromString(s, "yyyy-MM-dd HH:mm:ss");
        if (dt.isValid()) {
            points.append(qMakePair(dt.toSecsSinceEpoch(), index));
            ++index;
        }
    }

    m_plotWidget->setPoints(points);
}
