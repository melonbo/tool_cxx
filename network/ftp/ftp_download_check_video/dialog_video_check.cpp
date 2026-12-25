#include "dialog_video_check.h"
#include "ui_dialog_video_check.h"
#include <QtWidgets/QRadioButton>
#include <QtWidgets/QButtonGroup>
#include <QDate>
#include <QDateTime>
#include <QGuiApplication>
#include <QScreen>
#include <string.h>
#include <QDate>


struct st_video_info* video_info[3][12][31] = {nullptr};
QVector <struct st_video_info> vector_video_info;
char tmp_string[128] = {0};

Dialog_video_check::Dialog_video_check(QWidget *parent) :
    QDialog(parent),
    ui(new Ui::Dialog_video_check)
{
    ui->setupUi(this);
    gui_init();
    loadVideoInfo();
    time_range_start = getCurrentMonthTimestampStart();
    time_range_stop  = getNextMonthTimestamp(time_range_start);

    updateUITimeChange();
}

Dialog_video_check::~Dialog_video_check()
{
    delete ui;
}


void Dialog_video_check::gui_init()
{
    QScreen *screen = QGuiApplication::primaryScreen();
    if (screen) {
        int width = screen->geometry().width();
        this->setFixedWidth(width);
        qDebug() << "桌面宽度:" << width;
    }

    buttonGroup = new QButtonGroup(this);
    buttonGroup->addButton(ui->radioButton_year);
    buttonGroup->addButton(ui->radioButton_month);
    buttonGroup->addButton(ui->radioButton_week);
    buttonGroup->addButton(ui->radioButton_day);
    ui->radioButton_month->setChecked(true);

    this->setLayout(ui->horizontalLayout_2);
    ui->frame_button->setLayout(ui->horizontalLayout_3);
    ui->verticalLayout->setSpacing(0);  // 设置间距为 0

    for(int i=0; i<40*2; i++)
    {
        progressBar[i] = new CustomProgressBar(this);
        progressBar[i]->setChannel(i);
        progressBar[i]->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);  // 防止拉伸
        ui->verticalLayout->addWidget(progressBar[i]);
        label[i] = new QLabel(this);
        if(i%2==0)
        {
            label[i]->setText(QString::number(i/2+1));
        }
    }

    ui->verticalLayout->addWidget(ui->frame_bar);
    ui->verticalLayout->addWidget(ui->frame_ruler);
    ui->verticalLayout->addWidget(ui->frame_button);
    ui->horizontalLayout_3->addWidget(ui->label);
    ui->horizontalLayout_3->addWidget(ui->radioButton_year);
    ui->horizontalLayout_3->addWidget(ui->radioButton_month);
    ui->horizontalLayout_3->addWidget(ui->radioButton_week);
    ui->horizontalLayout_3->addWidget(ui->radioButton_day);
    ui->horizontalLayout_3->addStretch();
    ui->horizontalLayout_3->addWidget(ui->pushButton_period_last);
    ui->horizontalLayout_3->addStretch();
    ui->horizontalLayout_3->addWidget(ui->pushButton_period_next);
    ui->horizontalLayout_3->addStretch();
    ui->horizontalLayout_3->addWidget(ui->label_current_range);
    ui->horizontalLayout_3->addStretch();

}

void Dialog_video_check::on_radioButton_year_clicked()
{

}

void Dialog_video_check::on_radioButton_month_clicked()
{
    time_range_start = getMonthTimestampFormDay(time_range_start);
    time_range_stop  = getNextMonthTimestamp(time_range_start);
    updateUITimeChange();
    update();
}

void Dialog_video_check::on_radioButton_week_clicked()
{

}

void Dialog_video_check::on_radioButton_day_clicked()
{
    QDateTime datetime = progressBar[0]->getLastDay();
    time_range_start = getDayTimestampStart(datetime);
    time_range_stop = getNextDayTimestamp(time_range_start);
    updateUITimeChange();
    update();
}

void Dialog_video_check::on_pushButton_period_last_clicked()
{
    if(ui->radioButton_day->isChecked())
    {
        time_range_start = getPreviousDayTimestamp(time_range_start);
        time_range_stop = getPreviousDayTimestamp(time_range_stop);
    }
    else if(ui->radioButton_month->isChecked())
    {
        time_range_start = getPreviousMonthTimestamp(time_range_start);
        time_range_stop = getPreviousMonthTimestamp(time_range_stop);
    }
    else
    {
        return;
    }

    updateUITimeChange();
}

void Dialog_video_check::on_pushButton_period_next_clicked()
{
    if(ui->radioButton_day->isChecked())
    {
        time_range_start = getNextDayTimestamp(time_range_start);
        time_range_stop = getNextDayTimestamp(time_range_stop);
    }
    else if(ui->radioButton_month->isChecked())
    {
        time_range_start = getNextMonthTimestamp(time_range_start);
        time_range_stop = getNextMonthTimestamp(time_range_stop);
    }
    else
    {
        return;
    }

    updateUITimeChange();
}

void Dialog_video_check::updateUITimeChange()
{
    qDebug() << "set range " << time_range_start << time_range_stop;
    sprintf(tmp_string, "当前范围：%s 到 %s", formatTimestamp(time_range_start), formatTimestamp(time_range_stop));
    ui->label_current_range->setText(tmp_string);

    for(int i=0; i<40; i++)
    {
        progressBar[i]->setProgressRange(time_range_start, time_range_stop);
    }
}

void Dialog_video_check::paintEvent(QPaintEvent *event)
{
    ui->frame_ruler->setFixedSize(ui->frame_bar->width(), 20);
    drawRuler();
}

void Dialog_video_check::drawRuler_day()
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);

    // 设置画笔
    QPen pen;
    pen.setColor(Qt::black);
    painter.setPen(pen);

    // 设置字体
    QFont font;
    font.setPointSize(8);
    painter.setFont(font);

    int x_start = ui->frame_ruler->x();
    int x_end = ui->frame_ruler->x()+ui->frame_ruler->width();
    int y_line = ui->frame_ruler->y();
    int line_scale_height = 20;
    int totalHours = 24;  // 总天数
    int spacing = (x_end-x_start) / (totalHours);  // 每一天的间距
    x_end = (totalHours)*spacing+x_start;

    // 绘制刻度线和日期
    // 绘制竖直刻度线
    painter.drawLine(x_start, y_line, x_end, y_line);
    for (int i = 0; i <= totalHours; ++i) {
       // 计算每一天的位置
       int x = i * spacing + x_start;

       // 绘制竖直刻度线
       painter.drawLine(x, y_line-line_scale_height, x, y_line);

       // 显示日期文字
       painter.drawText(x, y_line+20, QString::number(i));  // 在下方绘制日期，适当调整位置
    }
}

void Dialog_video_check::drawRuler_month()
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);

    // 设置画笔
    QPen pen;
    pen.setColor(Qt::black);
    painter.setPen(pen);

    // 设置字体
    QFont font;
    font.setPointSize(8);
    painter.setFont(font);

    // 获取当前月份的第一个日期
    QDate startDate = QDate::currentDate().addDays(-QDate::currentDate().day() + 1);  // 本月第一天
    QDate endDate = startDate.addMonths(1);  // 下个月的第一天

    int x_start = ui->frame_ruler->x();
    int x_end = ui->frame_ruler->x()+ui->frame_ruler->width();
    int y_line = ui->frame_ruler->y();
    int line_scale_height = 20;
    int totalDays = startDate.daysTo(endDate);  // 总天数
    int spacing = (x_end-x_start) / (totalDays-1);  // 每一天的间距
    x_end = (totalDays-1)*spacing+x_start;

    // 绘制刻度线和日期
    // 绘制竖直刻度线
    painter.drawLine(x_start, y_line, x_end, y_line);
    for (int i = 0; i < totalDays; ++i) {
       // 计算每一天的位置
       int x = i * spacing + x_start;

       // 绘制竖直刻度线
       painter.drawLine(x, y_line-line_scale_height, x, y_line);

       // 显示日期文字
       QString dateText = startDate.addDays(i).toString("dd");
       painter.drawText(x, y_line+20, dateText);  // 在下方绘制日期，适当调整位置
    }
}

void Dialog_video_check::drawRuler()
{
    drawRuler_day();

    int x_start = ui->frame_ruler->x();
    int x_end = ui->frame_ruler->x()+ui->frame_ruler->width();
    for(int i=0; i<40*2; i++)
    {
        label[i]->setGeometry(0, progressBar[i]->y(), 20, progressBar[i]->height());
        progressBar[i]->setFixedWidth(x_end-x_start);
    }
}

#include <QFile>
#include <QTextStream>
#include <QStringList>
#include <QVector>

void Dialog_video_check::loadVideoInfo()
{
    QFile file("zhu.txt");
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        qDebug() << "无法打开文件:" << file.errorString();
        return;
    }

    QTextStream in(&file);  // 读取流
    while (!in.atEnd()) {
        QString line = in.readLine();  // 读取一行
        QStringList parts = line.split(" ");
// /home/root/app/video/disk1/081/20250214/34/NB8-821-34-20250214-204000.ts 166067544 1739565600 1739566200
        if (parts.size() == 4) {
            int channel = parts[0].mid(51,2).toInt();
            int time_start = parts[2].toInt();
            int time_stop = parts[3].toInt();

            struct st_video_info info;
            info.channel = channel;
            info.time_start = time_start;
            info.time_stop = time_stop;
            if(time_stamp_latest < time_start)
                time_stamp_latest = time_start;

            if(channel>=1 &&channel<=40)
            {
                progressBar[channel-1]->vector_video_info.push_back(info);
            }

        }
        else {
            qDebug() << line;
        }
    }

    file.close();  // 关闭文件
}

void CustomProgressBar::setPart(QPainter& painter, int start, int end){
    // 绘制高亮区间（红色）
    QRect rect = this->rect();
    int min = minimum();
    int max = maximum();
    int range = max-min;
    int startX = rect.width() * start / range;  // 计算开始位置
    int endX = rect.width() * end / range;      // 计算结束位置

    QRect highlightedRect(startX, 0, endX - startX, rect.height());

    painter.setBrush(QBrush(Qt::red));  // 高亮区间颜色为红色
    painter.drawRect(highlightedRect);
}

void CustomProgressBar::paintEvent(QPaintEvent *event)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);

    // 获取进度条的矩形区域
    QRect rect = this->rect();

    // 绘制背景
    painter.setBrush(QBrush(Qt::lightGray));  // 背景颜色
    painter.drawRect(rect);

    // 绘制当前进度条
    int progressWidth = rect.width() * value() / maximum();  // 根据当前进度计算进度条的宽度
    QRect progressRect(0, 0, progressWidth, rect.height());

    painter.setBrush(QBrush(Qt::green));  // 默认的进度条颜色
    painter.drawRect(progressRect);

//    setPart(painter, 0, 10000);
//    setPart(painter, 30000, 50000);

        for(auto info : vector_video_info){
            if(info.time_start>=range_min && info.time_stop<=range_max){
                setPart(painter, info.time_start-range_min, info.time_stop-range_min);
                datetime_last = QDateTime::fromSecsSinceEpoch(info.time_start);
            }
        }
}
