package com.hhx.opensamldemo.saml;

import net.shibboleth.utilities.java.support.resolver.CriteriaSet;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.Unmarshaller;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.criterion.EntityRoleCriterion;
import org.opensaml.saml.metadata.resolver.MetadataResolver;
import org.opensaml.saml.metadata.resolver.impl.AbstractMetadataResolver;
import org.opensaml.saml.metadata.resolver.impl.FilesystemMetadataResolver;
import org.opensaml.saml.metadata.resolver.index.impl.MetadataIndexManager;
import org.opensaml.saml.metadata.resolver.index.impl.RoleMetadataIndex;
import org.opensaml.saml.saml2.metadata.EntitiesDescriptor;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import org.opensaml.saml.saml2.metadata.IDPSSODescriptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.core.io.ResourceLoader;
import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import javax.annotation.PostConstruct;
import java.io.InputStream;

@Component
public class IdpMetadataManager {

    private static final ResourceLoader resourceLoader = new DefaultResourceLoader();
    private MetadataResolver metadataResolver;
    @PostConstruct
    public void initialize() throws Exception {
        // 创建HTTP元数据解析器（从IdP元数据URL获取）
        FilesystemMetadataResolver fileResolver = new FilesystemMetadataResolver(resourceLoader.getResource(SPConstants.IDP_METADATA_URL).getFile());
        fileResolver.setParserPool(XMLObjectProviderRegistrySupport.getParserPool());
//        MetadataIndexManager indexManager = new MetadataIndexManager();
        // 设置组件ID（必需）
        fileResolver.setId("IDP-Metadata-Resolver");
//        fileResolver.setIndexes();
        fileResolver.initialize();
        this.metadataResolver = fileResolver;
    }

    /**
     * 获取IdP的SSO描述符（包含登录端点、公钥等）
     */
    public IDPSSODescriptor getIDPSSODescriptor() throws Exception {
       ;
        Document document = XMLObjectProviderRegistrySupport.getParserPool().parse(resourceLoader.getResource(SPConstants.IDP_METADATA_URL).getInputStream());
        Element element = document.getDocumentElement();
        Unmarshaller unmarshaller = XMLObjectProviderRegistrySupport.getUnmarshallerFactory().getUnmarshaller(element);
        XMLObject xmlObject = unmarshaller.unmarshall(element);
        if(xmlObject instanceof EntityDescriptor){
            EntityDescriptor descriptors = (EntityDescriptor) xmlObject;
            return descriptors.getIDPSSODescriptor(SAMLConstants.SAML20P_NS);
        }
        throw new RuntimeException("No IDP SSO descriptor found in metadata");
    }
}