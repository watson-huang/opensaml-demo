package com.hhx.opensamldemo.saml;

import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.io.Marshaller;
import org.opensaml.core.xml.io.Unmarshaller;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.xml.sax.InputSource;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import java.io.StringReader;
import java.io.StringWriter;

/**
 * SAML对象与XML的序列化/反序列化工具类
 */
public class OpenSAMLSerializationUtils {

    /**
     * 将SAML对象（如AuthnRequest、Response）序列化为XML字符串
     *
     * @param xmlObject SAML对象（OpenSAML的XMLObject子类）
     * @return XML字符串
     * @throws Exception 序列化失败时抛出异常
     */
    public static String serializeSAMLObject(XMLObject xmlObject) throws Exception {
        // 1. 获取Marshaller（用于将XMLObject转换为DOM元素）
        Marshaller marshaller = XMLObjectSupport.getMarshaller(xmlObject);
        if (marshaller == null) {
            throw new IllegalArgumentException("No marshaller found for object: " + xmlObject.getClass().getName());
        }

        // 2. 将XMLObject转换为DOM元素
        Element element = marshaller.marshall(xmlObject);

        // 3. 将DOM元素转换为XML字符串
        TransformerFactory transformerFactory = TransformerFactory.newInstance();
        Transformer transformer = transformerFactory.newTransformer();
        StringWriter writer = new StringWriter();
        transformer.transform(new DOMSource(element), new StreamResult(writer));

        return writer.toString();
    }

    /**
     * 将XML字符串反序列化为SAML对象（如AuthnRequest、Response）
     *
     * @param xml XML字符串
     * @return SAML对象（OpenSAML的XMLObject子类）
     * @throws Exception 反序列化失败时抛出异常
     */
    public static XMLObject deserializeSAMLObject(String xml) throws Exception {
        // 1. 解析XML字符串为DOM文档
        DocumentBuilderFactory documentBuilderFactory = DocumentBuilderFactory.newInstance();
        documentBuilderFactory.setNamespaceAware(true); // 必须启用命名空间支持（SAML依赖XML命名空间）
        DocumentBuilder documentBuilder = documentBuilderFactory.newDocumentBuilder();
        Document document = documentBuilder.parse(new InputSource(new StringReader(xml)));
        Element element = document.getDocumentElement();

        // 2. 获取Unmarshaller（用于将DOM元素转换为XMLObject）
        Unmarshaller unmarshaller = XMLObjectSupport.getUnmarshaller(element);
        if (unmarshaller == null) {
            throw new IllegalArgumentException("No unmarshaller found for element: " + element.getLocalName());
        }

        // 3. 将DOM元素转换为XMLObject
        return unmarshaller.unmarshall(element);
    }
}
