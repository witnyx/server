package com.witnyx.cloud.demo;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.core.type.classreading.MetadataReader;
import org.springframework.core.type.classreading.MetadataReaderFactory;
import org.springframework.core.type.classreading.SimpleMetadataReaderFactory;
import org.springframework.core.type.filter.AnnotationTypeFilter;
import org.springframework.stereotype.Component;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The fence around the demo (plan M9c, ruling M9c-1): its code lives in its own package, which nothing else names;
 * each of its beans is in the {@code demo} profile; and only the few files listed here name the profile outside it.
 */
class DemoPackageBoundaryTest {

    static final String PACKAGE = "com.witnyx.cloud.demo";

    private static final Path MAIN = Path.of("src", "main", "java");

    private static final String PACKAGE_FOLDER = PACKAGE.replace('.', '/') + "/";

    /** The profile's name as Java writes it, in a {@code @Profile} or a profile check. */
    private static final Pattern NAMES_THE_PROFILE = Pattern.compile("\"!?demo\"");

    /**
     * The files outside the package that name the profile, under {@code src/main/java}: the four that ruling M9c-1
     * allows. {@code InstanceController.java} names it through {@code environment.matchesProfiles}, to tell the web
     * app that this is a demo (plan M9c, ruling M9c-10).
     */
    private static final Set<String> NAMING_THE_PROFILE = Set.of(
            "com/witnyx/cloud/archiver/ArchiverConfig.java",
            "com/witnyx/cloud/anchor/TimestampConfig.java",
            "com/witnyx/cloud/web/InstanceController.java",
            "com/witnyx/cloud/web/WebSecurity.java");

    @Test
    void nothingOutsideTheDemoPackageNamesIt() throws IOException {
        List<String> naming = new ArrayList<>();
        for (Path file : sourcesOutsideThePackage()) {
            if (Files.readString(file, StandardCharsets.UTF_8).contains(PACKAGE)) {
                naming.add(name(file));
            }
        }
        assertThat(naming).isEmpty();
    }

    @Test
    void everyDemoBeanIsInTheDemoProfile() throws ClassNotFoundException {
        List<Class<?>> components = new ArrayList<>();
        for (BeanDefinition candidate : componentsOfThePackage()) {
            components.add(Class.forName(candidate.getBeanClassName(), false, getClass().getClassLoader()));
        }

        assertThat(components).contains(DemoConfig.class, DemoGuard.class, DemoSeeder.class);
        for (Class<?> component : components) {
            Profile profile = AnnotatedElementUtils.findMergedAnnotation(component, Profile.class);
            assertThat(profile).as(component.getName()).isNotNull();
            assertThat(profile.value()).as(component.getName()).containsExactly("demo");
        }
    }

    @Test
    void onlyFourFilesNameTheProfile() throws IOException {
        List<String> naming = new ArrayList<>();
        for (Path file : sourcesOutsideThePackage()) {
            if (NAMES_THE_PROFILE.matcher(Files.readString(file, StandardCharsets.UTF_8)).find()) {
                naming.add(name(file));
            }
        }
        assertThat(naming).containsExactlyInAnyOrderElementsOf(NAMING_THE_PROFILE);
    }

    /** Every class of the package, main and test, nested ones included; none is loaded or initialized. */
    static List<Class<?>> classesOfThePackage() throws IOException, ClassNotFoundException {
        MetadataReaderFactory readers = new SimpleMetadataReaderFactory();
        List<Class<?>> classes = new ArrayList<>();
        for (Resource resource : new PathMatchingResourcePatternResolver()
                .getResources("classpath*:" + PACKAGE_FOLDER + "**/*.class")) {
            String name = readers.getMetadataReader(resource).getClassMetadata().getClassName();
            classes.add(Class.forName(name, false, DemoPackageBoundaryTest.class.getClassLoader()));
        }
        return classes;
    }

    /**
     * The package's candidate components, whatever their conditions: the scanner would otherwise leave out each
     * one whose profile is not active, the very ones this test is about.
     */
    private static Set<BeanDefinition> componentsOfThePackage() {
        ClassPathScanningCandidateComponentProvider scanner = new ClassPathScanningCandidateComponentProvider(false) {
            @Override
            protected boolean isCandidateComponent(MetadataReader reader) throws IOException {
                return new AnnotationTypeFilter(Component.class).match(reader, getMetadataReaderFactory());
            }
        };
        return scanner.findCandidateComponents(PACKAGE);
    }

    private static List<Path> sourcesOutsideThePackage() throws IOException {
        try (Stream<Path> files = Files.walk(MAIN)) {
            return files.filter(file -> file.toString().endsWith(".java"))
                    .filter(file -> !name(file).startsWith(PACKAGE_FOLDER))
                    .toList();
        }
    }

    /** The file's path under {@code src/main/java}, with {@code /} between its parts. */
    private static String name(Path file) {
        return MAIN.relativize(file).toString().replace(File.separatorChar, '/');
    }
}
