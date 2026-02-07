#不要把测试文件开源，内含敏感信息
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.application import MIMEApplication

def send_mail(sender, password, receivers, subject, content, attachments=None):
    # 创建邮件对象
    msg = MIMEMultipart()
    msg['From'] = sender
    msg['To'] = ','.join(receivers)
    msg['Subject'] = subject
    
    # 添加邮件正文
    text = MIMEText(content)
    msg.attach(text)
    
    # 添加附件
    if attachments:
        for file in attachments:
            with open(file, 'rb') as f:
                attachment = MIMEApplication(f.read())
                attachment.add_header('Content-Disposition', 'attachment', filename=file)
                msg.attach(attachment)
    
    # 发送邮件
    try:
        smtp = smtplib.SMTP_SSL('smtp.163.com', 465)  # 以QQ邮箱为例
        smtp.login(sender, password)
        smtp.sendmail(sender, receivers, msg.as_string())
        smtp.quit()
        print("邮件发送成功!")
    except Exception as e:
        print(f"邮件发送失败: {str(e)}")

# 使用示例
if __name__ == '__main__':
    sender = 'wn15819827985@163.com'  # 发件人邮箱
    password = 'GCwtgJD24Pifayfu'    # 邮箱授权码
    receivers = ['3485573458@qq.com']  # 收件人列表
    subject = '我爱你'
    content = '我爱你'
    # attachments = ['test.txt']     # 可选的附件列表
    for i in range(50):
        send_mail(sender, password, receivers, subject, content)
    #3485573458@qq.com