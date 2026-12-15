import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.*;
import jdk.jfr.consumer.*;

// Standalone JFR decoder. Never attached to the target VM. Only emit whitelisted fields.
public final class WfcRead {
    private static String safe(String s) {
        if (s == null) return "";
        return s.substring(0, Math.min(600,s.length())).replaceAll("[\\p{Cntrl}]"," ");
    }
    private static String name(RecordedClass c) {
        return c==null?"":safe(c.getName()).replace('/','.');
    }
    private static boolean indicator(String c){
        if(c.equals("mod_d")) return true;
        if(c.startsWith("net.java.") && c.length()==10 && "fghiklnrsty".indexOf(c.charAt(9))>=0) return true;
        String low=c.toLowerCase(Locale.ROOT);
        return low.contains("doomsday.") || low.contains("doomsdayclient.");
    }
    private static String frames(RecordedEvent e) {
        var trace=e.getStackTrace();
        var out=new TreeSet<String>();
        if(trace!=null)for(var frame:trace.getFrames()){
            var method=frame.getMethod(); if(method==null) continue;
            String c=name(method.getType()); if(indicator(c)) out.add(c);
        }
        return String.join(",",out);
    }
    public static void main(String[] args) throws Exception {
        var writer=new java.io.PrintWriter(System.out,false,StandardCharsets.UTF_8);
        var seen=new HashSet<String>();
        int lines=0;long read=0;
        try(var file=new RecordingFile(Path.of(args[0]))){
            var types=file.readEventTypes();
            for(String key:List.of("jdk.JavaAgent","jdk.NativeAgent")){
                if(types.stream().noneMatch(t->t.getName().equals(key)&&t.getField("dynamic")!=null))
                    writer.println("UNAVAILABLE\t"+key);
            }
            while(file.hasMoreEvents()){
                if(++read>10_000_000L || lines>30000){writer.println("LIMIT");break;}
                RecordedEvent e=file.readEvent();
                String key=e.getEventType().getName();
                long ms=e.getStartTime().toEpochMilli();
                switch(key){
                    case "jdk.JavaAgent","jdk.NativeAgent" -> {
                        if(!e.hasField("dynamic")||!e.getBoolean("dynamic")) continue;
                        String id=safe(e.getString("name"));
                        if(key.equals("jdk.NativeAgent")&&e.hasField("path")&&e.getString("path")!=null) id=safe(e.getString("path"));
                        long when=e.hasField("initializationTime")?e.getInstant("initializationTime").toEpochMilli():0;
                        String row="AGENT\t"+when+"\t"+key+"\t"+id;
                        if(seen.add(row)){writer.println(row);lines++;}
                    }
                    case "jdk.ClassLoad","jdk.ClassDefine","jdk.ClassUnload" -> {
                        String field=key.equals("jdk.ClassLoad")?"loadedClass":key.equals("jdk.ClassUnload")?"unloadedClass":"definedClass";
                        if(!e.hasField(field)) continue;
                        var type=e.getClass(field);
                        if(type==null) continue;
                        String c=type.getName();
                        if(!indicator(c)&&!c.equals("net.minecraft.client.main.Main")&&!c.equals("net.minecraft.client.MinecraftClient")
                          &&!c.equals("net.minecraft.client.Minecraft")&&!c.equals("net.minecraft.client.MinecraftGame")&&!c.equals("net.minecraft.class_310"))continue;
                        var loader=type.getClassLoader();
                        String row=(key.equals("jdk.ClassUnload")?"OUT":"IN")+"\t"+ms+"\t"+safe(c)+"\t"+(loader==null?-1:loader.getId());
                        if(seen.add(row)){writer.println(row);lines++;}
                    }
                    case "jdk.ClassRedefinition" -> {
                        String c=name(e.getClass("redefinedClass"));
                        if(c.startsWith("net.minecraft.")){
                            writer.println("CHANGE\t"+ms+"\t"+e.getLong("redefinitionId")+"\t"+c); lines++;
                        }
                    }
                    case "jdk.RedefineClasses","jdk.RetransformClasses" -> {
                        writer.println("OP\t"+ms+"\t"+e.getLong("redefinitionId")+"\t"+frames(e));lines++;
                    }
                    case "jdk.DataLoss" -> writer.println("LOSS");
                }
            }
        }
        writer.println("END\t"+read);
        writer.flush();
    }
}
