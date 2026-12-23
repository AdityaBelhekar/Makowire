MAKOWIRE: TEST GUIDE FOR WINDOWS

Makowire shows what Claude Code and Codex did on your computer, and points
out what looks risky. Thank you for testing it!


BEFORE YOU START

- Use your own computer. On a work or college computer, get permission first.
- In the Claude desktop app, Makowire only sees the CODE tab. It can't see
  normal chats. So use the Code tab for real tasks during the test.
- Makowire sends nothing over the internet. It keeps a copy of what it reads
  on your computer. You can erase it at the end.
- This is an early test version. It only warns. It doesn't protect you.


SET IT UP (5 minutes)

1. Right-click the zip, choose "Extract All", and open the new folder until
   you see mako.exe.
2. Click the address bar at the top of the window, type  powershell  and
   press Enter. A blue or black window opens.
   Don't use the terminal inside Claude, and don't ask Claude to do this.
3. Type this and press Enter, to see made-up examples:

       .\mako.exe demo

4. Now check your own computer:

       .\mako.exe scan --since all

   The first time can take a minute.

Windows may warn you, because the program isn't signed. Only continue if you
got the zip directly from the person who asked you to test. If your antivirus
blocks it, don't turn the antivirus off. Tell them instead.


EVERY DAY (1 minute)

Use Claude as usual. Once a day, open PowerShell in the folder again and run:

       .\mako.exe

To see the details of its alerts:

       .\mako.exe scan

An alert doesn't mean something bad happened. It means "have a look".
You don't need to use suspend or stop. They freeze or end a running session.


ON THE LAST DAY

1. Run this. It shows your alerts and asks if each was worth seeing:

       .\mako.exe feedback

2. It saves a file called makowire-feedback-(numbers).txt in the same folder.
   Open it and read it. It holds only counts: no names, commands or chats.
3. Send that file, with your answers to these questions:

   - Did you use the Code tab during the test? On about how many days?
   - What confused you?
   - Did it miss anything risky that you know about?
   - Would you keep using it? Why, or why not?

Please DON'T send screenshots of alerts, reports, or Makowire's database.
They can contain your private work and passwords.


REMOVE IT

1. Run this and type the word it asks for. It erases what Makowire stored:

       .\mako.exe purge

2. Delete the folder and the zip.
